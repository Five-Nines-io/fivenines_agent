"""The loop of the Kubernetes agent, against the stub that plays the server
(tests/kubernetes_stub.py) and a small Kubernetes API that knows one Secret.

The clock is false: a day of waiting takes no time. Only the tests of a signal
start a real process. Every test ends by looking for the key, each secret the
server gave and the pod's token in what was logged.
"""

import base64
import copy
import datetime
import gzip
import ipaddress
import json
import os
import re
import runpy
import signal
import socket
import ssl
import subprocess
import sys
import threading
import time
import types
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

import pytest

from fivenines_agent import env, shutdown
from fivenines_agent.bounded import WorkerTimeout
from fivenines_agent.cluster import __main__ as entry
from fivenines_agent.cluster import door, loop, reading, settings, vault
from tests import kubernetes_api
from tests import kubernetes_objects as k
from tests.kubernetes_stub import ANSWERS, KubernetesStub, load
from tests.test_cluster_reading import one_of_each

ROOT = Path(__file__).resolve().parent.parent
KEY = "example-key-planted"
TOKEN = "pod-token-planted"
OLD = "an-older-secret-planted-0123456789abcdef"
OTHER = "another-secret-planted-0123456789abcdef"
UID = "bd460f79-2c89-52a5-bd2c-7a2e19412317"
START = 1_798_020_000  # the wall clock at monotonic 0
WHEN = "2026-12-23T10:16:40Z"
MINUTE, PERSON, HOUR, DAY = 60, 300, 3600, 86400


class Done(BaseException):
    """The test has seen enough."""


class Clock:
    """What the loop reads of the time module. sleep() moves it."""

    def __init__(self):
        self.now = 1000.0
        self.until = 0.0
        self.sleeps = []

    def monotonic(self):
        return self.now

    def time(self):
        return START + self.now

    def sleep(self, seconds):
        assert seconds > 0
        self.sleeps.append(seconds)
        self.now += seconds
        if self.now >= self.until:
            raise Done


class Api:
    """The one Secret, behind the Kubernetes API. `mounted` is its directory
    in the pod, which follows only when sync() is called."""

    def __init__(self, mounted, server):
        self.mounted, self.address = mounted, server
        # As the chart and the manifest make it.
        self.data = {"kept_for": base64.b64encode(b"fivenines-agent").decode()}
        self.status = 200
        self.only_tries = False  # any other write is refused
        self.raw = None  # answered as it is
        self.location = None  # where its answers point
        self.webhook = {}  # what it writes instead, None for nothing
        self.version = 1
        self.before = lambda: None  # called before a write is looked at
        self.patches = []
        self.submitted = []  # each write asked for, decoded
        self.requests = []
        api = self

        class Handler(BaseHTTPRequestHandler):
            def do_PATCH(self):
                body = self.rfile.read(int(self.headers["Content-Length"]))
                self.send(*api.patch(self.path, self.headers, json.loads(body)))

            def send(self, status, body):
                self.send_response(status)
                self.send_header("Content-Length", str(len(body)))
                if api.location is not None:
                    self.send_header("Location", api.location)
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *_args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        threading.Thread(
            target=self.server.serve_forever,
            kwargs={"poll_interval": 0.01},
            daemon=True,
        ).start()

    def patch(self, path, headers, body):
        self.requests.append((path, dict(headers)))
        self.submitted.append(
            {name: base64.b64decode(it).decode() for name, it in body["data"].items()}
        )
        self.before()
        if self.status != 200 or self.only_tries and "tried_at" not in body["data"]:
            said = json.dumps({"message": self.held() or ""}).encode()
            return (503 if self.only_tries else self.status), said
        assert set(body) <= {"data", "metadata"}
        if body.get("metadata", {"resourceVersion": str(self.version)}) != {
            "resourceVersion": str(self.version)
        }:
            return 409, json.dumps({"message": self.held()}).encode()
        for name, value in {**body["data"], **self.webhook}.items():
            if name in body["data"] and value is not None:
                self.data[name] = value
        self.version += 1
        self.patches.append(sorted(body["data"]))
        if self.raw is not None:
            return 200, self.raw
        metadata = {"name": "fivenines-agent", "resourceVersion": str(self.version)}
        secret = {"kind": "Secret", "metadata": metadata, "data": self.data}
        return 200, json.dumps(secret).encode()

    def held(self):
        return base64.b64decode(self.data.get("secret", "")).decode()

    def put(self, secret):
        """What another agent of this cluster writes."""
        self.field("api-url", self.address)
        self.field("secret", secret)

    def field(self, name, value):
        """What a person patches."""
        self.data[name] = base64.b64encode(value.encode()).decode()
        self.version += 1

    def sync(self):
        self.mounted.mkdir(exist_ok=True)
        for name, value in self.data.items():
            (self.mounted / name).write_bytes(base64.b64decode(value))


class World:
    def __init__(self, tmp_path, stub, monkeypatch):
        self.stub, self.clock = stub, Clock()
        self.api = Api(tmp_path / "secret", stub.url)
        self.api.sync()
        self.key_file = tmp_path / "key"
        self.key_file.write_text(KEY + "\n")
        self.beside = tmp_path / "api-url"
        self.beside.write_text(stub.url)
        self.alive = tmp_path / "alive"
        account = tmp_path / "account"
        account.mkdir()
        self.token = TOKEN
        (account / "token").write_text(self.token)
        self.settings = settings.Settings(
            url=stub.url,
            tls=None,
            node="shop-1",
            cluster_name=None,
            chart_version="1.0.0",
            key_file=str(self.key_file),
            secret_dir=str(self.api.mounted),
            secret_name="fivenines-agent",
            namespace="fivenines",
            kubernetes_url=f"http://127.0.0.1:{self.api.server.server_address[1]}",
            service_account=str(account),
            verify_kubelets=True,
            liveness_file=str(self.alive),
        )
        example = load("examples/push/healthy.json")
        self.reading = {
            key: value
            for key, value in example.items()
            if key not in ("contract", "sent_at", "agent")
        }
        self.reading["cluster"]["uid_error"] = None
        self.reads = []  # (when, deadline)
        self.read_takes = 0
        self.calls = []  # (when, call, credential)
        self.credentials = {KEY, TOKEN, OLD, OTHER}
        self.on_sleep = None
        real_post = door.post

        def post(url, call, credential, *rest):
            self.calls.append((self.clock.now, call, credential))
            answer = real_post(url, call, credential, *rest)
            if answer.body.get("secret"):
                self.credentials.add(answer.body["secret"])
            return answer

        monkeypatch.setattr(door, "post", post)
        self.start()

    def start(self, read=None, **options):
        """A new process of the agent."""
        self.loop = loop.Loop(
            self.settings, read or self.read, clock=self.clock, **options
        )

    def report_to(self, url, **others):
        """Another server, for the agent, for its key and for what it keeps."""
        url = settings.address(url)
        self.settings = self.settings._replace(url=url, **others)
        self.beside.write_text(url)
        self.api.address = url
        if "secret" in self.api.data:
            self.api.field("api-url", url)
            self.api.sync()
        self.start()

    def read(self, deadline):
        self.reads.append((self.clock.now, deadline))
        self.clock.now += self.read_takes
        return copy.deepcopy(self.reading)

    def run(self, seconds):
        """Let `seconds` go by, from the first turn on; the calls made."""
        begin, before = self.clock.now, len(self.calls)
        self.clock.until = begin + seconds
        with pytest.raises(Done):
            self.loop.run()
        return [(round(when - begin), call) for when, call, _ in self.calls[before:]]

    def hold(self, secret=OLD, pending=False):
        """The cluster enrolled before this process started."""
        self.api.put(secret)
        self.api.sync()
        self.stub.add_cluster(secret, pending)
        self.start()

    def answers(self):
        return [request["answer"] for request in self.stub.requests]

    def last_body(self, call="collect"):
        return [r["body"] for r in self.stub.requests if r["call"] == call][-1]


def keep_in(logged):
    """A log() that keeps (level, text)."""
    return lambda text, level="info": logged.append((level, text))


@pytest.fixture
def world(tmp_path, monkeypatch, capfd):
    for name in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "LOG_LEVEL"):
        monkeypatch.delenv(name, raising=False)
        monkeypatch.delenv(name.lower(), raising=False)
    monkeypatch.setenv("LOG_LEVEL", "debug")
    logged = []
    monkeypatch.setattr(loop, "log", keep_in(logged))
    with KubernetesStub(key=KEY) as stub:
        world = World(tmp_path, stub, monkeypatch)
        world.logged = logged
        yield world
        world.api.server.shutdown()
        world.api.server.server_close()
    assert stub.refused == []
    out, err = capfd.readouterr()
    everything = out + err + "".join(text for _level, text in logged)
    # What server_address.certificate_hint() advises, nobody can do in a pod.
    for advice in ("system's list", "restart the agent"):
        assert advice not in everything
    bodies = "".join(json.dumps(request["body"]) for request in stub.requests)
    # Lists, since pytest takes minutes to explain a `not in` on the bodies.
    world.credentials.add(world.token)
    encoded = {base64.b64encode(it.encode()).decode() for it in world.credentials}
    for credential in world.credentials | encoded:
        found = [credential in everything, credential in bodies]
        assert (credential, found) == (credential, [False, False])
    for _path, headers in world.api.requests:
        assert headers["Authorization"] == f"Bearer {world.token}"
    # What it writes in the Secret, each thing in its own field.
    secrets = world.credentials - {KEY, world.token, kubernetes_api.TOKEN}
    for fields in world.api.submitted:
        if set(fields) == {"tried_at"}:
            assert re.fullmatch("[0-9TZ:-]{20} [0-9a-f-]{36}", fields["tried_at"])
        else:
            assert set(fields) == {"api-url", "cluster_uid", "secret"}
            assert fields["api-url"] == world.settings.url
            assert vault._UID.fullmatch(fields["cluster_uid"])
            right = fields["secret"] in secrets
            assert right, "another credential in the field `secret`"


def texts(world, level=None):
    return [text for at, text in world.logged if level in (None, at)]


# Enrolling


def test_it_enrolls_then_pushes_each_minute(world):
    calls = world.run(181)
    assert calls == [
        (0, "enroll"),
        (0, "collect"),
        (60, "collect"),
        (120, "collect"),
        (180, "collect"),
    ]
    assert [credential for _, _, credential in world.calls] == [KEY] + [
        world.api.held()
    ] * 4
    assert world.api.patches == [["tried_at"], ["api-url", "cluster_uid", "secret"]]
    pushed = [r["body"] for r in world.stub.requests if r["call"] == "collect"]
    assert [body["agent"]["seq"] for body in pushed] == [1, 2, 3, 4]
    assert len({body["agent"]["run_id"] for body in pushed}) == 1
    assert pushed[0]["sent_at"] == "2026-12-23T10:16:40Z"
    assert "uid_error" not in pushed[0]["cluster"]
    assert pushed[0]["pods"] == world.reading["pods"]
    # Said once, not each minute.
    assert texts(world) == [
        "The cluster's secret is kept in its Secret",
        "Enrolled",
        "The server stores what the agent reads",
    ]


def test_what_an_enrollment_says(world):
    world.run(1)
    body = world.last_body("enroll")
    assert body["cluster"] == {
        "uid": world.reading["cluster"]["uid"],
        "name": "k3s, 3 nodes",
        "git_version": "v1.37.4+k3s1",
    }
    assert "reason" not in body and "seq" not in body["agent"]
    assert body["nodes_total"] == 3
    assert set(body["nodes"][0]) == set(loop.NODE_FIELDS)
    path, headers = world.api.requests[0]
    assert path == "/api/v1/namespaces/fivenines/secrets/fivenines-agent"
    assert headers["Content-Type"] == "application/merge-patch+json"


def test_the_nodes_of_an_enrollment_its_own_first_then_the_oldest(world):
    row = world.reading["nodes"]["items"][0]
    rows = [
        {
            **row,
            "name": f"node-{i}",
            "created_at": f"2026-01-01T00:{i // 60:02}:{i % 60:02}Z",
        }
        for i in reversed(range(499))
    ]
    rows.append({**row, "name": "undated", "created_at": None})
    rows.append({**row, "name": "shop-1"})
    del rows[-1]["boot_digest"]
    world.reading["nodes"].update(items=rows, total=700, status="truncated")
    body, missing = world.loop._introduction(world.reading)
    assert missing is None
    assert body["nodes_total"] == 700
    names = [node["name"] for node in body["nodes"]]
    assert names == ["shop-1"] + [f"node-{i}" for i in range(499)]
    assert "boot_digest" not in body["nodes"][0]


@pytest.mark.parametrize(
    ("given", "version", "nodes", "name"),
    [
        ("shop", "v1.37.4+k3s1", 3, "shop"),
        (None, "v1.37.4+k3s1", 1, "shop-1"),
        (None, "v1.37.4+rke2r1", 3, "RKE2, 3 nodes"),
        (None, "v1.37.4-eks-ce1d5eb", 2, "EKS, 2 nodes"),
        (None, "v1.37.4-gke.1014001", 2, "GKE, 2 nodes"),
        (None, "v1.37.4", 2, "Kubernetes, 2 nodes"),
        (None, None, 2, "Kubernetes, 2 nodes"),
    ],
)
def test_the_name_of_a_cluster(world, given, version, nodes, name):
    world.settings = world.settings._replace(cluster_name=given)
    world.start()
    world.reading["cluster"]["git_version"] = version
    section = world.reading["nodes"]
    section.update(items=section["items"][:nodes], total=nodes)
    world.run(1)
    assert world.last_body("enroll")["cluster"]["name"] == name


@pytest.mark.parametrize(
    ("status", "why"),
    [
        (403, "Role must allow `patch`"),
        (404, "does not exist"),
        (401, "refuses the service account's token"),
        (422, "HTTP 422"),
    ],
)
def test_no_enrollment_while_the_secret_cannot_be_written(world, status, why):
    world.api.status = status
    assert world.run(61) == []
    assert len(texts(world, "error")) == 1 and why in texts(world)[0]
    world.api.status = 200
    assert world.run(1)[0] == (0, "enroll")


def test_no_enrollment_when_the_kubernetes_api_does_not_answer(world):
    with socket.create_server(("127.0.0.1", 0)) as closed:
        port = closed.getsockname()[1]
    world.settings = world.settings._replace(kubernetes_url=f"http://127.0.0.1:{port}")
    world.start()
    assert world.run(1) == []
    assert "no answer: ConnectionError, NewConnectionError" in texts(world)[0]


@pytest.mark.parametrize(
    "raw",
    [
        b"not json",
        b"[]",
        b'{"data": 3}',
        b'{"data": {"secret": ""}}',
        b'{"data": {"secret": ""}, "metadata": {}}',
    ],
)
def test_no_enrollment_when_the_answer_to_the_write_cannot_be_read(world, raw):
    world.api.raw = raw
    assert world.run(1) == []
    assert "its answer cannot be read" in texts(world)[0]


@pytest.mark.parametrize("instead", [None, "", "b3RoZXI=", 3])
def test_no_enrollment_when_the_write_is_changed_on_its_way(world, instead):
    """An admission webhook: the API answers 200 all the same."""
    world.api.webhook = {"tried_at": instead}
    assert world.run(61) == []
    assert len(texts(world)) == 1
    assert "the API did not keep tried_at as sent" in texts(world)[0]
    world.api.webhook = {}
    assert world.run(1)[0] == (0, "enroll")


def test_no_enrollment_without_the_pods_token(world):
    os.remove(os.path.join(world.settings.service_account, "token"))
    assert world.run(1) == []
    assert texts(world) == ["Cannot read the service account's token"]


@pytest.mark.parametrize(
    ("change", "why"),
    [
        (
            lambda reading: reading["cluster"].update(uid=None, uid_error="forbidden"),
            "kube-system could not be read (forbidden; the agent's ClusterRole must "
            "allow get)",
        ),
        (
            lambda reading: reading["nodes"].update(
                status="error", items=None, total=None, error="timeout"
            ),
            "the nodes could not be read (timeout)",
        ),
        (lambda reading: reading.pop("nodes"), "nodes could not be read (not read)"),
        (
            lambda reading: reading["nodes"].update(items=[], total=0),
            "lists no node",
        ),
    ],
)
def test_no_enrollment_without_the_nodes_or_the_uid(world, change, why):
    change(world.reading)
    assert world.run(61) == []
    assert world.api.requests == []
    assert len(texts(world)) == 1 and why in texts(world)[0]


def test_an_answer_lost_on_the_way_is_asked_for_again(world):
    """The server took the enrollment and we never heard: it holds us for 3
    minutes, then gives another secret."""
    world.stub.answer("enroll", "answer_lost", times=1)
    world.run(1)
    (lost,) = world.stub.secrets()
    world.credentials.add(lost)
    assert world.api.held() == ""
    world.clock.now += 59
    world.stub.answer("enroll", "202_verifying", times=2)
    assert world.run(121) == [
        (0, "enroll"),
        (60, "enroll"),
        (120, "enroll"),
        (120, "collect"),
    ]
    assert {credential for _, call, credential in world.calls if call == "enroll"} == {
        KEY
    }
    assert world.stub.requests[-1]["answer"] == "collect_200_stored"
    assert world.stub.secrets() == [world.api.held()] != [lost]


def test_an_enrollment_that_times_out_is_asked_for_again(world, monkeypatch):
    """The same, the answer being only late, its status included: our worker is
    abandoned."""
    ended = threading.Event()
    post = door.post
    monkeypatch.setattr(door, "post", lambda *args: post(*args[:6]))

    def bounded(call, seconds, what):
        if what == "The call to Fivenines" and not ended.is_set():
            call()  # the server took it
            raise WorkerTimeout(Worker(ended), seconds)
        return call()

    world.start(bounded=bounded)
    world.clock.sleep = lambda seconds, sleep=world.clock.sleep: (
        world.clock.now >= 1090 and ended.set(),
        sleep(seconds),
    )
    # At 60 the first one still runs: none is sent beside it.
    assert world.run(121) == [(0, "enroll"), (120, "enroll"), (120, "collect")]
    assert "The call to Fivenines took more than 32 seconds" in texts(world)[0]
    assert "of an earlier turn still runs" in texts(world)[1]


@pytest.mark.parametrize(
    "body",
    [
        "not json",
        [],
        {"status": "enrolled"},
        {"status": "enrolled", "secret": "short"},
        {"status": "enrolled", "secret": "a secret with blanks\r\nX-Header: planted"},
        {"status": "pending", "secret": None},
    ],
)
@pytest.mark.parametrize("http_status", [200, 202])
def test_an_answer_to_enroll_without_its_secret_is_a_lost_one(world, http_status, body):
    world.stub.answer("enroll", {"http_status": http_status, "body": body}, times=1)
    assert world.run(61) == [(0, "enroll"), (60, "enroll"), (60, "collect")]
    assert world.api.patches == [
        ["tried_at"],
        ["tried_at"],
        ["api-url", "cluster_uid", "secret"],
    ]


def test_a_secret_that_cannot_be_kept_is_used_and_kept_later(world):
    """The write worked before the enrollment and no longer does."""
    world.api.only_tries = True
    assert world.run(61) == [(0, "enroll"), (0, "collect"), (60, "collect")]
    assert world.api.held() == ""
    world.api.only_tries = False
    assert world.run(1) == [(0, "collect")]
    assert world.api.held() == world.calls[-1][2]


@pytest.mark.parametrize(
    "webhook, named",
    [
        ({"secret": None}, "secret"),
        ({"secret": "b3RoZXI="}, "secret"),
        ({"cluster_uid": None}, "cluster_uid"),
        ({"secret": None, "cluster_uid": None}, "secret and cluster_uid"),
    ],
)
def test_a_secret_changed_on_its_way_is_not_a_kept_one(world, webhook, named):
    world.api.webhook = webhook
    assert world.run(121) == [
        (0, "enroll"),
        (0, "collect"),
        (60, "collect"),
        (120, "collect"),
    ]
    # After a write that failed, a look at what is there comes first.
    assert world.api.patches == [["tried_at"], ["api-url", "cluster_uid", "secret"]] * 3
    assert f"did not keep {named} as sent" in texts(world, "error")[0]
    assert "The cluster's secret is kept in its Secret" not in texts(world)
    world.api.webhook = {}
    assert world.run(1) == [(0, "collect")]
    assert world.api.held() == world.calls[-1][2]


def test_a_secret_is_written_each_minute_whatever_the_wait(world):
    world.stub.answer("collect", "410_ignored", times=1)
    world.api.only_tries = True
    calls = world.run(601)
    assert calls == [(0, "enroll"), (0, "collect")]
    # The try, the write right after the enroll, then both each minute.
    assert len(world.api.requests) == 2 + 2 * 10
    world.api.only_tries = False
    begin, world.clock.until = world.clock.now, world.clock.now + 61
    with pytest.raises(Done):
        world.loop._wait(begin, begin + DAY)
    assert world.api.held() == world.calls[-1][2]
    assert world.api.patches[-2:] == [
        ["tried_at"],
        ["api-url", "cluster_uid", "secret"],
    ]


def test_a_late_write_never_takes_the_place_of_a_secret_installed_since(world):
    """What the agent holds could not be written at first."""
    world.api.only_tries = True
    world.run(1)
    given = world.calls[-1][2]
    world.api.only_tries = False
    world.api.put(OTHER)
    world.stub.add_cluster(OTHER)
    assert world.run(1) == [(0, "collect")]
    assert world.api.held() == world.calls[-1][2] == OTHER != given
    assert texts(world)[-1] == "The Secret holds another secret: using it"


def test_a_write_given_up_too_early_takes_the_place_of_nothing(world):
    """It found another secret, and nobody waited for its answer any more."""
    world.api.only_tries = True
    world.run(1)
    world.api.only_tries = False
    world.api.put(OTHER)
    world.stub.add_cluster(OTHER)
    bounded, given_up = world.loop._call_bounded, []

    def hasty(call, seconds, what):
        found = bounded(call, seconds, what)
        if "write" in what and not given_up:
            given_up.append(found)
            raise WorkerTimeout(threading.Thread(), seconds)
        return found

    world.loop._call_bounded = hasty
    assert world.run(61) == [(0, "collect"), (60, "collect")]
    assert given_up == [OTHER]
    assert world.api.held() == world.calls[-1][2] == OTHER


def test_two_agents_that_enroll_at_once_do_not_lock_each_other_out(world, monkeypatch):
    """Two pods of one copy, during an update: the server gives each a secret,
    and the last one it gave is the only one that works."""
    world.hold()
    world.stub.answer("collect", "409_copy", times=2)
    first, second = world.loop, loop.Loop(world.settings, world.read, clock=world.clock)
    for agent in (first, second):
        agent._turn(world.clock.now)
    post = door.post

    def at_once(url, call, *rest):
        # The first one enrolls and keeps its secret while the second one,
        # which saw none, enrolls.
        monkeypatch.setattr(door, "post", post)
        first._turn(world.clock.now)
        return post(url, call, *rest)

    monkeypatch.setattr(door, "post", at_once)
    # The second one asks with what it found at once: refused, it goes back to
    # its own and writes it, before a restart can lose it.
    assert second._turn(world.clock.now) == world.clock.now + MINUTE
    assert [credential for *_, credential in world.calls[2:]] == [
        OLD,
        OLD,
        first._secret,
    ]
    assert world.answers()[-1] == "401_unauthorized"
    assert "going back to the one the server gave" in texts(world, "warn")[-1]
    assert world.api.held() == second._secret != first._secret
    world.clock.now += MINUTE
    second._turn(world.clock.now)
    assert world.answers()[-1] == "collect_202_pending"
    assert world.api.held() == world.calls[-1][2] == second._secret
    # The first one finds it there.
    first._turn(world.clock.now)
    assert world.answers()[-1] == "401_unauthorized"
    world.api.sync()
    first._turn(world.clock.now)
    assert world.answers()[-1] == "collect_202_pending"


@pytest.mark.parametrize(
    "answer, known",
    [
        ("202_pending", True),
        ("202_verifying", True),
        ("402_subscription_inactive", True),
        ("403_disabled", True),
        ("410_ignored", True),
        ("429_rate_limited", False),
        ("503_unavailable", False),
        ({"http_status": 200, "body": {}}, False),
        ({"http_status": 503, "body": {"status": "pending"}}, False),
    ],
)
def test_a_secret_the_server_knows_is_not_given_up_at_its_next_401(
    world, answer, known
):
    """A 401 can be a passing one: only what never was known is given up."""

    def install():
        if len(world.api.requests) == 2:
            world.api.put(OTHER)

    world.api.before = install
    world.stub.add_cluster(OTHER)
    world.stub.answer("collect", answer, times=1)
    assert world.run(1) == [(0, "enroll"), (0, "collect")]
    world.stub.answer("collect", "401_unauthorized", times=1)
    world.loop._turn(world.clock.now)
    assert world.answers()[-1] == "401_unauthorized"
    assert world.calls[-1][2] == OTHER
    assert (world.api.held() == world.loop._secret == OTHER) is known


def test_what_each_answer_of_the_contract_says_of_a_secret():
    """A new answer to a push has to be given its place here."""
    said = {None: set(), True: set(), False: set()}
    for name, answer in ANSWERS.items():
        if "collect" in answer["calls"]:
            answer = door.Answer(answer["http_status"], answer["body"], 0)
            said[door.knows_secret(answer)].add(name)
    assert said == {
        True: {
            "collect_200_stored",
            "collect_200_already_stored",
            "collect_200_superseded",
            "collect_202_pending",
            "202_verifying",
            "402_subscription_inactive",
            "403_disabled",
            "collect_403_no_room",
            "collect_409_copy",
            "410_ignored",
        },
        False: {"401_unauthorized"},
        None: {
            "400_bad_json",
            "413_too_large",
            "422_invalid",
            "429_rate_limited",
            "503_unavailable",
        },
    }


@pytest.mark.parametrize("http_status", [200, 202, 401, 402, 403, 409, 410, 503])
def test_an_answer_that_is_not_the_servers_says_nothing_of_a_secret(http_status):
    """What stands before the server answers with the same statuses."""
    for body in (
        {},
        {"status": "ok"},
        {"status": ["stored"], "error": ["unauthorized"]},
        {"status": "error", "error": "forbidden"},
        # Words of the contract, with another status than theirs.
        {"status": "unauthorized", "error": "stored"},
    ):
        answer = door.Answer(http_status, body, 0)
        assert door.knows_secret(answer) is None


@pytest.mark.parametrize("refusal", [{}, {"error": "forbidden"}])
def test_a_401_that_is_not_the_servers_writes_over_nothing(world, refusal):
    """A person installed the secret that works. Only the server's own word
    gives it up for the one it gave before, and its word can come later."""

    def install():
        if len(world.api.requests) == 2:
            world.api.put(OTHER)

    world.api.before = install
    world.stub.add_cluster(OTHER)
    world.stub.answer("collect", {"http_status": 401, "body": refusal}, times=1)
    assert world.run(HOUR) == [(0, "enroll"), (0, "collect")]
    given = world.loop._set_aside
    assert world.api.held() == world.loop._secret == OTHER
    world.stub.answer("collect", "401_unauthorized", times=1)
    assert world.run(MINUTE + 1) == [(0, "collect"), (MINUTE, "collect")]
    assert [credential for *_, credential in world.calls[1:]] == [OTHER, OTHER, given]
    assert world.answers()[-2:] == ["401_unauthorized", "collect_200_stored"]
    assert world.api.held() == given


def test_a_secret_found_long_after_an_enroll_is_tried_at_once(world):
    """The write failed at first, and a copy is asked about each 5 minutes."""
    world.hold()
    world.stub.answer("collect", "409_copy", times=1)
    world.stub.add_cluster(OTHER)
    world.api.only_tries, begin = True, world.clock.now

    def install():
        if world.api.only_tries and world.clock.now >= begin + 2 * MINUTE:
            world.api.only_tries = False
            world.api.put(OTHER)

    world.api.before = install
    calls = world.run(181)
    assert calls[:2] == [(0, "collect"), (60, "enroll")]
    assert calls[2] == (120, "collect")
    assert world.calls[2][2] == world.api.held() == OTHER


def test_a_secret_that_worked_is_not_given_up_for_the_one_before(world):
    """A person installed it: revoked later, it stays the one that is asked."""

    def install():
        if len(world.api.requests) == 2:
            world.api.put(OTHER)

    world.api.before = install
    world.stub.add_cluster(OTHER)
    assert world.run(1) == [(0, "enroll"), (0, "collect")]
    world.stub.revoke()
    calls = world.run(HOUR + 61)
    assert calls[:2] == [(0, "collect"), (HOUR, "collect")]
    assert {credential for *_, credential in world.calls[1:]} == {OTHER}
    assert world.api.held() == OTHER


def test_a_secret_installed_right_before_a_write_is_kept(world):
    """Between the look and the write."""

    def install():
        if len(world.api.requests) == 2:
            world.api.put(OTHER)

    world.api.before = install
    world.stub.add_cluster(OTHER)
    assert world.run(61) == [(0, "enroll"), (0, "collect"), (60, "collect")]
    assert world.api.held() == world.calls[-1][2] == OTHER
    assert texts(world, "error") == []


def test_a_secret_changed_right_before_a_write_is_written_at_once(world):
    """By what does not touch the secret: it is in this process alone until
    then."""

    def label():
        if len(world.api.requests) == 2:
            world.api.version += 1

    world.api.before = label
    assert world.run(1) == [(0, "enroll"), (0, "collect")]
    assert world.api.held() == world.calls[-1][2]
    assert world.api.patches == [["tried_at"]] * 2 + [
        ["api-url", "cluster_uid", "secret"]
    ]
    assert texts(world, "error") == []


def test_a_secret_that_keeps_changing_is_written_later(world):
    def label():
        if "tried_at" not in world.api.submitted[-1]:
            world.api.version += 1

    world.api.before = label
    world.run(1)
    # Twice, not for ever: the try, a write, a look, a write.
    assert len(world.api.requests) == 4 and world.api.held() == ""
    assert "something else keeps changing it" in texts(world, "error")[0]
    world.api.before = lambda: None
    world.run(1)
    assert world.api.held() == world.calls[-1][2]


def test_the_writes_of_a_secret_share_their_time(world, monkeypatch):
    """The loop waits for all of them together."""
    kept = vault.Vault(world.settings)
    clock = types.SimpleNamespace(monotonic=iter([0, 0, 6]).__next__)
    monkeypatch.setattr(vault, "time", clock)
    with pytest.raises(vault.VaultError, match="takes too long"):
        kept.save(OLD, UID, set(), WHEN, 10)
    assert world.api.patches == [["tried_at"]]


def test_a_slow_api_keeps_the_secret_at_the_second_try(world, monkeypatch):
    """The first one has the time of a look alone: what it saw serves."""

    def slow():
        world.clock.now += 5.1

    world.api.before = slow
    monkeypatch.setattr(vault, "time", world.clock)
    kept = vault.Vault(world.settings)
    with pytest.raises(vault.VaultError, match="takes too long"):
        kept.save(OLD, UID, set(), WHEN, 10)
    assert kept.save(OLD, UID, set(), WHEN, 10) is None
    assert world.api.patches == [["tried_at"], ["api-url", "cluster_uid", "secret"]]
    assert world.api.held() == OLD


def test_a_refused_secret_is_written_all_the_same(world):
    """The server can take it again: only the Secret outlives this process."""
    world.api.only_tries = True
    world.stub.answer("collect", "401_unauthorized", times=1)
    world.run(121)
    given = world.calls[-1][2]
    assert world.answers()[-1] == "401_unauthorized"
    assert world.api.held() == ""
    world.api.only_tries = False
    assert world.run(1) == [(0, "collect")]
    assert world.answers()[-1] == "collect_200_stored"
    assert world.api.held() == given


def test_a_secret_found_while_writing_a_refused_one_is_used_at_once(world):
    """The API shows it a minute before the mounted file does."""
    world.api.only_tries = True
    world.stub.answer("collect", "401_unauthorized", times=1)
    world.stub.add_cluster(OTHER)
    sleep = world.clock.sleep

    def install(seconds):
        sleep(seconds)
        if world.clock.now >= begin + 1000 and world.api.held() == "":
            world.api.put(OTHER)

    begin, world.clock.sleep = world.clock.now, install
    calls = world.run(HOUR)
    assert calls[:2] == [(0, "enroll"), (0, "collect")]
    assert 1000 < calls[2][0] <= 1080 and world.calls[2][2] == OTHER
    assert world.api.held() == OTHER


def test_a_refused_secret_is_not_taken_back_for_another_refused_one(world):
    world.api.only_tries = True
    world.stub.answer("collect", "401_unauthorized", times=1)
    world.run(1)
    world.api.only_tries = False
    world.api.put(OTHER)
    assert world.run(HOUR + 1) == [(0, "collect"), (HOUR, "collect")]
    assert {credential for *_, credential in world.calls[2:]} == {OTHER}
    assert world.api.held() == OTHER


def test_two_tries_never_write_the_same_thing(world):
    """A clock that goes back, or that stopped: a patch that changes nothing
    passes on a Secret that is immutable."""
    kept = vault.Vault(world.settings)
    for _ in range(3):
        kept.try_write(WHEN, 10)
    assert len({fields["tried_at"] for fields in world.api.submitted}) == 3


@pytest.mark.parametrize("mark", [None, "fivenines", ""])
def test_a_secret_that_is_not_the_agents_is_not_an_empty_one(world, mark):
    """The mounted files still show the one that was there."""
    del world.api.data["kept_for"]
    if mark is not None:
        world.api.data["kept_for"] = base64.b64encode(mark.encode()).decode()
    assert world.run(61) == []
    assert len(texts(world)) == 1
    assert (
        "has no field `secret`, and no `kept_for: fivenines-agent`" in texts(world)[0]
    )
    assert "not enrolling" in texts(world)[0]
    world.api.put("")
    assert world.run(1)[0] == (0, "enroll")


def test_nothing_is_said_between_an_enrollment_and_its_write(world, monkeypatch):
    """A stdout that nobody reads would hold the answer there."""
    order = []
    monkeypatch.setattr(loop, "log", lambda *_: order.append("log"))
    world.api.before = lambda: order.append("write")
    world.run(1)
    assert order[:3] == ["write", "write", "log"]


def test_nothing_is_said_before_the_push_that_settles_two_secrets(world, monkeypatch):
    """The one the server gave is in this process alone until then."""
    order, post = [], door.post

    def install():
        order.append("write")
        if len(world.api.requests) == 2:
            world.api.put(OTHER)

    def ask(url, call, *rest):
        order.append(call)
        return post(url, call, *rest)

    world.api.before = install
    monkeypatch.setattr(door, "post", ask)
    monkeypatch.setattr(loop, "log", lambda text, *_: order.append(text))
    world.run(1)
    calls, (found, enrolled, kept, back) = order[:-4], order[-4:]
    assert set(calls) == {"write", "enroll", "collect"} and calls[-1] == "write"
    assert found == "The Secret holds another secret: using it"
    assert "nroll" in enrolled
    assert kept == "The cluster's secret is kept in its Secret"
    assert back.startswith("The secret found in the Secret is refused: going back")
    assert world.api.held() == world.loop._secret != OTHER


def test_a_write_that_cannot_even_start_ends_nothing(world):
    """Out of threads, in the middle of a long wait."""
    world.stub.answer("collect", "410_ignored", times=1)
    world.api.only_tries = True
    world.run(1)
    bounded = world.loop._call_bounded

    def starved(call, seconds, what):
        raise RuntimeError(world.calls[-1][2])

    world.loop._call_bounded = starved
    world.clock.until = world.clock.now + 121
    with pytest.raises(Done):
        world.loop._wait(world.clock.now, world.clock.now + DAY)
    assert "RuntimeError" in texts(world, "error")[-1]
    world.loop._call_bounded, world.api.only_tries = bounded, False
    assert world.run(1) == [(0, "collect")]
    assert world.api.held() == world.calls[-1][2]


def test_a_secret_is_written_when_nothing_can_be_read(world):
    world.api.only_tries = True
    world.run(1)
    world.api.only_tries = False
    world.loop._reader = lambda deadline: {}["a defect of ours"]
    assert world.run(1) == []
    assert world.api.held() == world.calls[-1][2]


def test_an_enrollment_key_refused_is_read_again_each_hour(world):
    world.key_file.write_text(OTHER)
    assert world.run(HOUR + 1) == [(0, "enroll"), (HOUR, "enroll")]
    assert "The enrollment key is refused" in texts(world, "error")[0]
    world.key_file.write_text(KEY)
    world.clock.now += HOUR
    assert world.run(1)[0] == (0, "enroll")
    assert world.answers()[-2:] == ["enroll_200_enrolled", "collect_200_stored"]


# The Secret at start


def test_a_restart_with_the_secret_filled_never_uses_the_key(world):
    world.key_file.unlink()
    world.hold()
    assert world.run(61) == [(0, "collect"), (60, "collect")]
    assert world.api.requests == []


def test_what_a_refused_agent_says_to_do(world):
    """Another secret, or no agent and no Secret. Installing again is a new pod
    with the same Secret."""
    world.hold()
    world.stub.revoke()
    world.stub.key = KEY
    assert world.run(1) == [(0, "collect")]
    [said] = texts(world)
    steps = ["Installing again,", '"New key" in its settings', "remove the agent"]
    places = [said.index(step) for step in steps]
    assert places == sorted(places)
    world.start()
    assert world.run(1) == [(0, "collect")]
    assert KEY not in [credential for *_, credential in world.calls]
    del world.api.data["secret"]
    (world.api.mounted / "secret").unlink()
    world.start()
    assert world.run(1) == [(0, "enroll"), (0, "collect")]
    assert world.answers()[-1] == "collect_200_stored"


@pytest.mark.parametrize("shown", [None, ""])
def test_a_restart_before_the_mounted_file_follows(world, shown):
    """The container restarts right after it enrolled: its files still show no
    secret, and the answer to the write says what the Secret holds."""
    world.hold()
    (world.api.mounted / "secret").unlink()
    if shown is not None:
        (world.api.mounted / "secret").write_text(shown)
    assert world.run(1) == [(0, "collect")]
    assert world.calls[-1][2] == OLD
    assert texts(world)[0] == "The Secret already holds a secret: not enrolling"


@pytest.mark.parametrize("held", ["neither ascii: \u00e9", "too short"])
def test_a_secret_nobody_can_read_is_not_overwritten(world, held):
    world.api.put(held)
    assert world.run(1) == []
    assert "holds something that is not a cluster's secret" in texts(world)[0]


@pytest.mark.parametrize("held", ["%%%", "\u00e9", 3])
def test_a_secret_that_is_not_base64_is_not_overwritten(world, held):
    world.api.field("api-url", world.stub.url)
    world.api.data["secret"] = held
    assert world.run(1) == []
    assert "holds something that is not a cluster's secret" in texts(world)[0]


def test_a_blank_secret_is_an_empty_one(world):
    world.api.put(" \n")
    world.api.sync()
    assert world.run(1)[0] == (0, "enroll")


@pytest.mark.parametrize(
    ("spoil", "why"),
    [
        (lambda path: path.unlink(), "FileNotFoundError"),
        (lambda path: (path.unlink(), path.mkdir()), "Cannot read"),
        (lambda path: path.write_bytes(b"\xff\xfe"), "UnicodeDecodeError"),
        (lambda path: path.write_bytes(b"a" * 5000), "ValueError"),
        (lambda path: path.write_text("not a secret"), "not a cluster's secret"),
    ],
)
@pytest.mark.parametrize("marked", [True, False])
def test_a_secret_that_cannot_be_read_is_not_an_empty_one(world, spoil, why, marked):
    path = world.api.mounted / "secret"
    path.write_text("")
    if why != "FileNotFoundError":  # without it, what is there is no server's
        (world.api.mounted / "api-url").write_text(world.stub.url)
    if why == "FileNotFoundError" or not marked:
        (world.api.mounted / "kept_for").unlink()
    spoil(path)
    assert world.run(61) == []
    assert world.reads == [] and world.api.requests == []
    assert len(texts(world)) == 1
    assert why in texts(world)[0] and "not enrolling" in texts(world)[0]


@pytest.mark.parametrize("mark", ["fivenines", "", "fivenines-agent-2", "\u00e9"])
def test_no_secret_beside_another_mark_is_not_an_empty_one(world, mark):
    (world.api.mounted / "kept_for").write_text(mark, encoding="utf-8")
    assert world.run(1) == [] and world.api.requests == []
    assert "not enrolling" in texts(world)[0]


@pytest.mark.parametrize(
    "name, holds", [("secret", ""), ("kept_for", "fivenines-agent")]
)
def test_it_enrolls_once_the_files_are_there(world, name, holds):
    """An empty `secret`, made by hand, is enough by itself."""
    (world.api.mounted / "kept_for").unlink()
    assert world.run(1) == []
    if name == "secret":
        world.api.data = {"secret": ""}
    (world.api.mounted / name).write_text(holds)
    assert world.run(1)[0] == (0, "enroll")
    assert world.api.held() == world.loop._secret


def test_a_mark_made_by_hand_with_a_line_break_is_not_ours(world):
    """The mounted file and the API hold the same bytes."""
    mark = "fivenines-agent\n"
    (world.api.mounted / "kept_for").write_text(mark)
    world.api.data = {"kept_for": base64.b64encode(mark.encode()).decode()}
    assert "enroll" not in [call for _, call in world.run(61)]
    assert "secret" not in world.api.data
    assert "not enrolling" in texts(world)[0]


@pytest.mark.parametrize("key", [None, "", "two words", "line\nbreak"])
def test_no_enrollment_without_a_key(world, key):
    if key is None:
        world.key_file.unlink()
    else:
        world.key_file.write_text(key)
    assert world.run(61) == []
    assert len(texts(world)) == 1 and "enrollment key" in texts(world)[0]


# Each answer to a push


@pytest.mark.parametrize(
    ("answer", "wait", "why"),
    [
        ("collect_200_stored", MINUTE, "stores"),
        ("collect_200_already_stored", MINUTE, "stores"),
        ("collect_200_superseded", MINUTE, "newer agent"),
        ("collect_202_pending", PERSON, "accept it"),
        ("202_verifying", MINUTE, "Another agent"),
        ("400_bad_json", MINUTE, "bad_json"),
        ("401_unauthorized", HOUR, "will not enroll again by itself"),
        ("402_subscription_inactive", PERSON, "subscription"),
        ("403_disabled", PERSON, "disabled"),
        ("collect_403_no_room", PERSON, "Fivenines has no room left for this cluster;"),
        ("410_ignored", DAY, "ignored"),
        ("413_too_large", MINUTE, "8 MB"),
        ("422_invalid", MINUTE, "(invalid): /"),
        ("429_rate_limited", MINUTE, "HTTP 429"),
        ("503_unavailable", 120, "HTTP 503"),
        ("network_error", MINUTE, "No answer from http"),
        ({"http_status": 500}, MINUTE, "HTTP 500"),
        ({"http_status": 404, "body": "<html>"}, MINUTE, "HTTP 404"),
        ({"http_status": 201}, MINUTE, "HTTP 201"),
        ({"http_status": 403, "body": "<html>"}, PERSON, "disabled"),
        ({"http_status": 202, "body": "cut {"}, PERSON, "accept it"),
        ({"http_status": 200, "body": "[" * 5000}, MINUTE, "stores"),
        ({"http_status": 200, "body": "a" * 70000}, MINUTE, "stores"),
    ],
)
def test_an_answer_to_a_push(world, answer, wait, why):
    world.hold()
    world.stub.answer("collect", answer, times=1)
    assert world.run(wait + 1) == [(0, "collect"), (wait, "collect")]
    assert why in texts(world)[0]
    assert ("every 5 minutes" in texts(world)[0]) == (wait == PERSON)
    # Asking again is another push, never the same one.
    first, second = [r["body"] for r in world.stub.requests]
    assert (first["agent"]["seq"], second["agent"]["seq"]) == (1, 2)
    assert first["sent_at"] != second["sent_at"]
    # Nothing is read while it waits, and the loop shows that it lives.
    assert len(world.reads) == 2
    assert max(world.clock.sleeps) <= 30


@pytest.mark.parametrize(
    ("answer", "wait"),
    [
        ("202_verifying", MINUTE),
        ("400_bad_json", MINUTE),
        ("402_subscription_inactive", PERSON),
        ("403_disabled", PERSON),
        ("410_ignored", DAY),
        ("413_too_large", MINUTE),
        ("422_invalid", MINUTE),
        ("429_rate_limited", MINUTE),
        ("503_unavailable", 120),
        ("network_error", MINUTE),
        ({"http_status": 409}, MINUTE),
    ],
)
def test_an_answer_to_an_enrollment(world, answer, wait):
    world.stub.answer("enroll", answer, times=1)
    assert world.run(wait + 1) == [(0, "enroll"), (wait, "enroll"), (wait, "collect")]
    assert {c for _, call, c in world.calls if call == "enroll"} == {KEY}


@pytest.mark.parametrize(
    ("retry_after", "wait"),
    [
        ("5", 60),
        ("61", 61),
        ("0090", 90),
        ("3600", 3600),
        ("3601", 3600),
        ("9" * 5000, 3600),
        ("-90", 60),
        ("90.5", 60),
        ("Wed, 23 Dec 2026 10:30:00 GMT", 60),
        ("\u0669\u0669\u0669".encode().decode("latin-1"), 60),
        ("", 60),
    ],
)
@pytest.mark.parametrize("http_status", [429, 503, 500])
def test_retry_after(world, http_status, retry_after, wait):
    world.hold()
    given = {"http_status": http_status, "headers": {"Retry-After": retry_after}}
    world.stub.answer("collect", given, times=1)
    assert world.run(wait + 1) == [(0, "collect"), (wait, "collect")]


def test_retry_after_counts_from_the_answer(world):
    world.hold()
    world.read_takes = 40
    given = {"http_status": 503, "headers": {"Retry-After": "90"}}
    world.stub.answer("collect", given, times=1)
    assert world.run(131)[1] == (40 + 90 + 40, "collect")


@pytest.mark.parametrize(
    ("config", "wait"),
    [
        ({"interval_seconds": 30}, 30),
        ({"interval_seconds": 300, "unknown": 1}, 300),
        ({"interval_seconds": 3600}, 3600),
        ({"interval_seconds": 3601}, 60),
        ({"interval_seconds": 29}, 60),
        ({"interval_seconds": True}, 60),
        ({"interval_seconds": "300"}, 60),
        ({}, 60),
        ([], 60),
    ],
)
def test_the_interval_of_the_server(world, config, wait):
    world.hold()
    body = {"status": "stored", "config": config}
    world.stub.answer("collect", {"http_status": 200, "body": body}, times=1)
    assert world.run(wait + 1) == [(0, "collect"), (wait, "collect")]


@contextmanager
def somewhere_else():
    """(its address, what reached it): each connection, whatever it asks for."""
    listener = socket.create_server(("127.0.0.1", 0))
    listener.settimeout(0.05)
    reached, over = [], threading.Event()

    def serve():
        while not over.is_set():
            try:
                connection, _ = listener.accept()
            except TimeoutError:
                continue
            with connection:
                connection.settimeout(5)
                reached.append(connection.recv(65536))
                connection.sendall(b"HTTP/1.1 204 No Content\r\n\r\n")

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{listener.getsockname()[1]}", reached
    finally:
        over.set()
        thread.join(5)
        listener.close()


@pytest.mark.parametrize("http_status", [301, 302, 307, 308])
@pytest.mark.parametrize("call", ["enroll", "collect"])
def test_a_redirect_is_never_followed(world, http_status, call):
    """Neither the key nor the secret goes where it points, and the address,
    which can hold anything, is not in the log."""
    if call == "collect":
        world.hold()
    with somewhere_else() as (url, reached):
        to = {"Location": f"{url}/planted/{call}"}
        world.stub.answer(call, {"http_status": http_status, "headers": to})
        assert world.run(121) == [(0, call), (60, call), (120, call)]
        assert reached == []
    said = [text for text in texts(world) if "HTTP" in text]
    assert said == [f"The server answered HTTP {http_status} to {call}; trying again"]
    assert "planted" not in "".join(texts(world))


@pytest.mark.parametrize("http_status", [301, 302, 307, 308])
def test_a_redirect_of_the_secrets_write_is_never_followed(world, http_status):
    """Nor is it a write: nothing is enrolled, and the agent goes on."""
    with somewhere_else() as (url, reached):
        world.api.status, world.api.location = http_status, f"{url}/planted"
        for write in (
            lambda kept: kept.try_write(WHEN, 10),
            lambda kept: kept.save(OTHER, UID, set(), WHEN, 10),
        ):
            with pytest.raises(vault.VaultError, match=f": HTTP {http_status}$"):
                write(vault.Vault(world.settings))
        assert world.run(121) == []
        assert reached == []
    assert len(world.api.requests) == 5 and world.api.patches == []
    assert len(texts(world)) == 1 and "planted" not in texts(world)[0]
    world.api.status = 200
    assert world.run(61) == [(0, "enroll"), (0, "collect"), (60, "collect")]


REDIRECT = b"HTTP/1.1 302 Found\r\nLocation: /elsewhere\r\nContent-Length: %d\r\n\r\n"


def test_the_body_of_a_redirect_stops_at_the_cap():
    """requests would read it whole, to prepare the request it does not send."""
    chunk, sent = b"a" * 65536, []
    size = 64 * 1024 * 1024

    def body():
        yield REDIRECT % size
        for _ in range(size // len(chunk)):
            yield chunk
            sent.append(len(chunk))

    with answering(body()) as (url, _got):
        status, _headers, kept = door.send("POST", url, KEY, b"", {}, 20, 1000)
    assert (status, kept) == (302, b"")
    # What the sockets of both ends hold, far from the whole.
    assert sum(sent) < size / 2


def test_the_body_of_a_redirect_stops_at_the_deadline(monkeypatch):
    """And its status is known before."""
    monkeypatch.setattr(door, "CONNECT_TIMEOUT", 0.2)
    known = []
    begin = time.monotonic()
    with answering([REDIRECT % 400] + [b"a"] * 400, pause=0.02) as (url, _got):
        status, _headers, kept = door.send(
            "POST",
            url,
            KEY,
            b"",
            {},
            0.5,
            1000,
            arrived=lambda status, _headers: known.append(time.monotonic() - begin),
        )
        took = time.monotonic() - begin
    assert (status, kept) == (302, b"")
    assert known[0] < took < 4  # 8 seconds for the whole of it
    assert known[0] < 0.5


def test_a_redirect_to_nowhere_is_an_answer_too():
    head = b"HTTP/1.1 302 Found\r\nLocation: http://[\r\nContent-Length: 0\r\n\r\n"
    with answering([head]) as (url, _got):
        assert door.send("POST", url, KEY, b"", {}, 10, 1000)[0] == 302


def test_a_401_stops_the_pushes_for_good(world):
    world.hold()
    world.stub.revoke()
    assert world.run(3 * HOUR + 1) == [(at * HOUR, "collect") for at in range(4)]
    assert {credential for _, _, credential in world.calls} == {OLD}
    assert world.api.requests == []
    # Said again each time, a line an hour.
    assert len(texts(world, "error")) == 4
    # An emptied Secret changes nothing: the key does not serve again.
    world.api.put("")
    world.api.sync()
    assert world.run(HOUR + 1) == [(0, "collect"), (HOUR, "collect")]
    del world.api.data["secret"]
    (world.api.mounted / "secret").unlink()
    assert world.run(HOUR + 1) == [(0, "collect"), (HOUR, "collect")]


def test_after_a_401_another_secret_is_used_at_once(world):
    """Its file is not there, then cannot be read, before it holds the other."""
    world.hold()
    world.stub.revoke()
    world.stub.add_cluster(OTHER)
    sleep, file = world.clock.sleep, world.api.mounted / "secret"

    def replace(seconds):
        sleep(seconds)
        since = world.clock.now - begin
        if 60 <= since < 120:
            file.unlink(missing_ok=True)
        elif 120 <= since < 180:
            file.write_bytes(b"\xff")
        elif since >= 180 and world.api.held() == OLD:
            world.api.put(OTHER)
            world.api.sync()
            replaced.append(world.clock.now)

    replaced = []
    begin, world.clock.sleep = world.clock.now, replace
    # The same wait goes on all along: the hour that the 401 ordered.
    world.run(300)
    refused, *after = world.calls
    assert refused == (begin, "collect", OLD)
    assert after, "the other secret waits for the hour"
    assert after[0][0] - replaced[0] <= 60
    assert {credential for _when, _call, credential in after} == {OTHER}
    assert world.answers()[1:] == ["collect_200_stored"] * len(after)


def test_a_secret_replaced_in_the_middle_of_the_hour(world):
    world.hold()
    world.stub.revoke()
    world.stub.add_cluster(OTHER)
    sleep = world.clock.sleep

    def replace(seconds):
        sleep(seconds)
        if world.clock.now >= begin + 1000 and world.api.held() == OLD:
            world.api.put(OTHER)
            world.api.sync()

    begin, world.clock.sleep = world.clock.now, replace
    calls = world.run(HOUR)
    assert calls[:3] == [(0, "collect"), (1020, "collect"), (1080, "collect")]


@pytest.mark.parametrize(
    "refused, wait", [("401_unauthorized", HOUR), ("410_ignored", 24 * HOUR)]
)
def test_a_secret_replaced_right_before_the_next_try(world, refused, wait):
    """During the last sleep of the hour, or of the day."""
    world.hold()
    world.stub.answer("collect", refused, times=1)
    world.stub.add_cluster(OTHER)
    sleep = world.clock.sleep

    def replace(seconds):
        sleep(seconds)
        if world.clock.now == begin + wait and world.api.held() == OLD:
            world.api.put(OTHER)
            world.api.sync()

    begin, world.clock.sleep = world.clock.now, replace
    assert world.run(wait + 1) == [(0, "collect"), (wait, "collect")]
    assert world.calls[-1][2] == OTHER


@pytest.mark.parametrize(
    "answer, wait",
    [
        ({"http_status": 429, "headers": {"Retry-After": "600"}}, 600),
        ({"http_status": 200, "body": {"config": {"interval_seconds": 900}}}, 900),
    ],
)
def test_another_secret_shortens_no_wait_after_the_one_of_a_401(world, answer, wait):
    world.hold()
    world.stub.answer("collect", "401_unauthorized", times=1)
    world.stub.answer("collect", answer, times=1)
    world.stub.add_cluster(OTHER)
    world.run(HOUR + 1)
    world.api.put(OTHER)
    world.api.sync()
    asked = world.calls[-1][0]
    world.clock.until = asked + wait + 1
    with pytest.raises(Done):
        world.loop._turn(world.loop._wait(asked, asked + wait))
        world.clock.sleep(2)
    assert world.calls[-1][0] == asked + wait


def at(world, moments):
    """Do each thing of `moments`, {seconds from now: what}, once its time has
    come, in the middle of the agent's waits."""
    sleep, begin, left = world.clock.sleep, world.clock.now, dict(moments)

    def slept(seconds):
        sleep(seconds)
        for when in [when for when in left if world.clock.now >= begin + when]:
            left.pop(when)()

    world.clock.sleep = slept


def install(world, secret):
    world.api.put(secret)
    world.api.sync()


@pytest.mark.parametrize(
    "refusal, changed, asked",
    [("401", 1000, 1020), ("410_ignored", 1000, 1020), ("401", 10, 60)],
)
def test_another_key_is_used_at_once(world, refusal, changed, asked):
    """A key cut short, corrected in the middle of the hour, or of the first
    minute; no file, an empty one and the same key change nothing."""
    world.key_file.write_text(OLD)
    if refusal != "401":
        world.stub.key = OLD
        world.stub.answer("enroll", refusal, times=1)

    def correct():
        world.stub.key = KEY
        world.key_file.write_text(KEY)

    middle = {
        300: world.key_file.unlink,
        500: lambda: world.key_file.write_text(""),
        700: lambda: world.key_file.write_bytes(b"\xff"),
        900: lambda: world.key_file.write_text(OLD + "\n"),
    }
    at(world, {**(middle if changed > 900 else {}), changed: correct})
    assert world.run(asked + 1) == [
        (0, "enroll"),
        (asked, "enroll"),
        (asked, "collect"),
    ]
    assert [credential for *_, credential in world.calls[:2]] == [OLD, KEY]
    # The refusal alone is said, nothing of what the file went through.
    assert len(texts(world, "error")) + len(texts(world, "warn")) == 1


def test_a_second_key_refused_is_said_too(world):
    world.key_file.write_text(OLD)
    at(world, {100: lambda: world.key_file.write_text(OTHER)})
    assert world.run(HOUR) == [(0, "enroll"), (120, "enroll")]
    assert len(texts(world, "error")) == 2


def test_a_secret_put_there_after_a_refused_key_is_used_at_once(world):
    world.key_file.write_text(OLD)
    world.stub.add_cluster(OTHER)
    at(world, {1000: lambda: install(world, OTHER)})
    assert world.run(1021) == [(0, "enroll"), (1020, "collect")]
    assert world.calls[-1][2] == OTHER


def test_an_ignored_cluster_uses_another_secret_at_once(world):
    world.hold()
    world.stub.answer("collect", "410_ignored", times=1)
    world.stub.add_cluster(OTHER)
    at(world, {1000: lambda: install(world, OTHER)})
    assert world.run(1021) == [(0, "collect"), (1020, "collect")]
    assert [credential for *_, credential in world.calls] == [OLD, OTHER]


def test_nothing_new_in_the_files_makes_no_call(world):
    """A day of each refusal, the files read all along."""
    world.key_file.write_text(OLD)
    assert world.run(DAY + 1) == [(at * HOUR, "enroll") for at in range(25)]
    world.stub.answer("enroll", "410_ignored")
    world.stub.key = OLD
    assert world.run(DAY + 1) == [(0, "enroll"), (DAY, "enroll")]
    world.hold()
    world.stub.answer("collect", "410_ignored")
    # An emptied Secret does not bring the key back.
    at(world, {1000: lambda: install(world, "")})
    assert world.run(DAY + 1) == [(0, "collect"), (DAY, "collect")]


@pytest.mark.parametrize(
    "answer, wait",
    [
        ("402_subscription_inactive", PERSON),
        ("403_disabled", PERSON),
        ("collect_403_no_room", PERSON),
        ("collect_202_pending", PERSON),
        ("202_verifying", MINUTE),
        ({"http_status": 429, "headers": {"Retry-After": "600"}}, 600),
    ],
)
def test_a_secret_the_server_knows_is_kept_whatever_the_file_holds(world, answer, wait):
    """Two agents of one cluster: the server took one for a copy, which wrote
    the copy's secret in the Secret. The other keeps its own while a person has
    the cluster disabled, or the cluster stays silent once enabled again."""
    world.hold()
    world.stub.answer("collect", answer, times=2)
    world.stub.add_cluster(OTHER, pending=True)
    at(world, {20: lambda: install(world, OTHER)})
    calls = world.run(2 * wait + 61)
    assert calls == [(when, "collect") for when in (0, wait, 2 * wait, 2 * wait + 60)]
    assert {credential for *_, credential in world.calls} == {OLD}
    assert world.answers()[-1] == "collect_200_stored"


@pytest.mark.parametrize("late", [True, False])
def test_an_ignored_copy_never_takes_the_originals_secret_again(world, late):
    """The original's is still in the file, or is put back in the Secret."""
    world.hold()
    world.stub.answer("collect", "409_copy", times=1)
    world.stub.answer("collect", "410_ignored")
    if not late:
        at(world, {90: world.api.sync, 1000: lambda: install(world, OLD)})
    calls = world.run(60 + PERSON + DAY + 1)
    assert calls == [
        (0, "collect"),
        (60, "enroll"),
        (60 + PERSON, "collect"),
        (60 + PERSON + DAY, "collect"),
    ]
    own = world.calls[-1][2]
    assert OLD not in [credential for *_, credential in world.calls[2:]]
    assert (world.api.mounted / "secret").read_text() == OLD
    assert world.api.held() == (own if late else OLD)


def test_an_ignored_copy_enrolls_as_a_copy_again(world):
    world.hold()
    world.stub.answer("collect", "409_copy", times=1)
    world.stub.answer("enroll", "410_ignored", times=1)
    assert world.run(60 + DAY + 1) == [
        (0, "collect"),
        (60, "enroll"),
        (60 + DAY, "enroll"),
    ]
    assert world.last_body("enroll")["reason"] == "copy"
    assert {credential for *_, credential in world.calls} == {OLD}


def test_an_ignored_secret_that_is_not_kept_yet_is_not_lost(world):
    """Another one is found in the Secret, which the server refuses: the agent
    goes back to the one it alone has."""
    world.hold()
    world.api.only_tries = True
    world.stub.answer("collect", "409_copy", times=1)
    world.stub.answer("collect", "410_ignored", times=1)

    def another():
        world.api.only_tries = False
        install(world, OTHER)

    at(world, {1000: another})
    world.run(1300)
    own = world.calls[2][2]
    asked = [credential for *_, credential in world.calls[:5]]
    assert asked == [OLD, OLD, own, OTHER, own]
    assert world.api.held() == own


def test_a_secret_put_back_after_its_own_401_is_not_used(world):
    world.hold()
    world.stub.revoke()
    world.run(1)
    world.api.put(OTHER)
    world.api.sync()
    assert world.run(61) == [(0, "collect")]
    assert world.calls[-1][2] == OTHER
    world.api.put(OLD)
    world.api.sync()
    calls = world.run(1800)
    assert [credential for _, _, credential in world.calls[-len(calls) :]] == [OTHER]


def test_a_copy_enrolls_with_its_secret_then_asks_every_five_minutes(world):
    world.hold()
    world.stub.answer("collect", "409_copy", times=1)
    calls = world.run(60 + 2 * PERSON + 1)
    assert calls == [
        (0, "collect"),
        (60, "enroll"),
        (60 + PERSON, "collect"),
        (60 + 2 * PERSON, "collect"),
    ]
    assert world.last_body("enroll")["reason"] == "copy"
    assert world.calls[1][2] == OLD
    assert world.calls[2][2] == world.api.held() != OLD
    assert world.answers()[-1] == "collect_202_pending"
    world.stub.accept()
    assert world.run(61) == [(0, "collect"), (60, "collect")]
    assert world.answers()[-1] == "collect_200_stored"


def test_a_copy_whose_secret_is_refused_enrolls_no_more(world):
    world.hold()
    world.stub.answer("collect", "409_copy", times=1)
    world.run(1)
    world.stub.revoke()
    world.key_file.unlink()  # not looked at
    assert world.run(HOUR + 1) == [(0, "enroll"), (HOUR, "collect")]
    assert "will not enroll again by itself" in texts(world, "error")[-1]
    assert {credential for _when, _call, credential in world.calls} == {OLD}
    # A person gives it another secret.
    world.api.put(OTHER)
    world.api.sync()
    world.stub.add_cluster(OTHER)
    assert world.run(61) == [(0, "collect"), (60, "collect")]
    assert [credential for *_, credential in world.calls[-2:]] == [OTHER, OTHER]


def test_a_copy_that_was_deleted_never_takes_the_originals_secret_again(world):
    """Its own was never written: the file still holds the original's."""
    world.hold()
    world.api.only_tries = True
    world.stub.answer("collect", "409_copy", times=1)
    world.stub.answer("collect", "401_unauthorized")
    calls = world.run(2 * HOUR)
    assert calls == [
        (0, "collect"),
        (60, "enroll"),
        (60 + PERSON, "collect"),
        (60 + PERSON + HOUR, "collect"),
    ]
    assert OLD not in [credential for *_, credential in world.calls[2:]]
    assert world.api.held() == OLD


def test_a_copy_enrolls_with_its_own_secret_whatever_its_secret_still_holds(world):
    """The original's, which somebody put back: one it had already."""
    world.hold()
    for answer in ("409_copy", "409_copy"):
        world.stub.answer("collect", answer, times=1)
    assert world.run(61) == [(0, "collect"), (60, "enroll")]
    world.api.put(OLD)
    assert world.run(61) == [(0, "collect"), (60, "enroll")]
    assert OLD not in [credential for *_, credential in world.calls[2:]]


def test_a_copy_that_restarts_before_its_file_follows(world):
    """Its file still holds the original's secret, the Secret its own."""
    world.hold()
    world.api.put(OTHER)
    world.stub.add_cluster(OTHER, pending=True)
    world.stub.answer("collect", "409_copy", times=1)
    assert world.run(61) == [(0, "collect"), (60, "collect")]
    assert world.calls[-1][2] == OTHER


def test_a_copy_does_not_enroll_while_its_former_secret_is_not_kept(world):
    world.hold()
    world.stub.answer("collect", "409_copy", times=1)
    world.loop._uid, world.loop._unsaved, world.api.status = UID, True, 503
    assert world.run(121) == [(0, "collect")]
    world.api.status = 200
    assert world.run(1) == [(0, "enroll")]


def test_the_pointers_of_a_422(world):
    world.hold()
    fields = ["", "/pods/items/3/uid", "/a value", OLD, 3, "/nodes"]
    body = {"status": "error", "error": "invalid", "fields": fields}
    world.stub.answer("collect", {"http_status": 422, "body": body}, times=1)
    world.stub.answer("collect", {"http_status": 422, "body": {"fields": 3}}, times=1)
    world.run(61)
    assert texts(world) == [
        "The server refused what the agent sent (invalid): (the whole body), "
        "/pods/items/3/uid",
        "The server refused what the agent sent (invalid): no field named",
    ]


def test_a_server_that_echoes_the_credential(world):
    """The fixture looks for it in the log. This one has the shape of a name in
    a pointer."""
    held = "0123456789abcdef" * 2
    world.credentials.add(held)
    world.hold(held)
    for status in (200, 202, 400, 401, 402, 403, 409, 410, 413, 422, 429, 500):
        echo = {"status": held, "error": held, "message": held, "fields": [f"/{held}"]}
        answer = {"http_status": status, "headers": {"X-Echo": held}, "body": echo}
        world.stub.answer("collect", answer, times=1)
        world.start()
        world.run(1)
    assert len(texts(world)) == 12


# The clock


def test_the_loop_does_not_drift(world):
    world.hold()
    world.read_takes = 44.7
    pushed = [when for when, _call in world.run(600)]
    assert pushed == [round(44.7 + 60 * i) for i in range(10)]


def test_a_turn_that_runs_into_the_next_skips_it(world):
    world.hold()
    body = {"status": "stored", "config": {"interval_seconds": 30}}
    world.stub.answer("collect", {"http_status": 200, "body": body})
    world.read_takes = 40
    world.run(181)
    assert [when - 1000 for when, _ in world.reads] == [0, 60, 120, 180]


def test_a_machine_that_was_starved_starts_a_new_grid(world):
    world.hold()
    world.run(1)
    sleep = world.clock.sleep

    def starved(seconds):
        world.clock.sleep = sleep
        sleep(seconds)
        world.clock.now += 500

    world.clock.sleep = starved
    world.run(700)
    begin = world.reads[1][0]
    late, after = world.reads[2][0], world.reads[3][0]
    assert late - begin > 500 and after - late == 60
    assert world.reads[2][1] - late == 45


def test_the_reading_has_45_seconds(world):
    world.hold()
    world.run(1)
    when, deadline = world.reads[0]
    assert deadline - when == 45


class Worker:
    """A thread left behind, until `ended` is set."""

    def __init__(self, ended):
        self._ended = ended

    def is_alive(self):
        return not self._ended.is_set()


def test_a_reading_that_outlives_its_time(world):
    """Said as such in the push; none is started beside it; after 3 minutes the
    file of the liveness probe is left alone."""
    world.api.data["cluster_uid"] = base64.b64encode(UID.encode()).decode()
    world.hold()
    ended, started = threading.Event(), []

    def bounded(call, seconds, what):
        if what != "The reading" or ended.is_set():
            return call()
        started.append(seconds)
        world.clock.now += seconds
        raise WorkerTimeout(Worker(ended), seconds)

    world.start(bounded=bounded)
    calls = world.run(181)
    assert [when for when, _ in calls] == [47, 60, 120, 180]
    assert started == [47]
    body = world.last_body()
    assert body["cluster"]["api"] == {"status": "unreachable", "error": "deadline"}
    assert body["cluster"]["uid"] == UID
    for name in loop.SECTIONS:
        assert (body[name]["status"], body[name]["error"]) == ("error", "deadline")
        assert body[name]["read_at"]
    assert world.alive.exists()
    world.clock.now = 1000 + 47 + 181
    world.alive.unlink()
    world.run(61)
    assert not world.alive.exists()
    assert sum("stuck" in text for text in texts(world)) == 1
    ended.set()
    world.run(61)
    assert world.alive.exists()
    assert world.last_body()["cluster"]["api"]["status"] == "ok"


def test_a_pod_where_no_thread_can_start(world):
    """Its limit of processes: nothing is read, nothing is stuck either."""
    world.hold()
    world.run(1)
    bounded, full = world.loop._call_bounded, [True]

    def starved(call, seconds, what):
        if full[0]:
            raise RuntimeError("can't start new thread")
        return bounded(call, seconds, what)

    world.loop._call_bounded = starved
    world.run(181)
    assert world.alive.exists()
    world.alive.unlink()
    world.run(61)
    assert not world.alive.exists()
    assert sum("No thread can start" in text for text in texts(world)) == 1
    full[0] = False
    world.run(61)
    assert world.alive.exists()


def test_a_pod_where_only_the_reading_finds_a_thread(world):
    """It comes back at once with an API that it could not ask."""
    world.hold()
    full = [True]
    world.start(no_thread=lambda: full[0])
    world.run(241)
    assert world.alive.exists()
    world.alive.unlink()
    world.run(61)
    assert not world.alive.exists()
    assert sum("No thread can start" in text for text in texts(world)) == 1
    full[0] = False
    world.run(61)
    assert world.alive.exists()
    # Once, before a long wait, says nothing of the time since.
    full[0] = True
    world.run(1)
    world.alive.unlink()
    world.clock.now += DAY
    world.loop._touch()
    assert world.alive.exists()


def test_a_call_left_behind_after_the_reading_gave_up(world):
    """Known only once the loop waits, for a day here."""
    world.hold()
    world.stub.answer("collect", "410_ignored", times=1)
    ended, left = threading.Event(), []
    world.start(left_behind=lambda: left[0] if left else None)
    world.run(1)
    left.append(Worker(ended))
    begin, world.clock.until = world.clock.now, world.clock.now + 181
    with pytest.raises(Done):
        world.loop._wait(begin, begin + DAY)
    assert world.alive.exists()
    world.alive.unlink()
    world.clock.until = world.clock.now + 61
    with pytest.raises(Done):
        world.loop._wait(begin, begin + DAY)
    assert not world.alive.exists()
    ended.set()


def test_without_a_uid_nothing_says_which_cluster_this_is(world):
    world.hold()
    world.reading["cluster"].update(uid=None, uid_error="unreachable")
    assert world.run(1) == []
    assert "kube-system could not be read (unreachable)" in texts(world)[0]
    # Kept beside the secret, it serves when the API is down.
    (world.api.mounted / "cluster_uid").write_text("not a uid")
    assert world.run(1) == []
    (world.api.mounted / "cluster_uid").write_text(UID + "\n")
    assert world.run(1) == [(0, "collect")]
    assert world.last_body()["cluster"]["uid"] == UID


def test_a_reading_that_raises_pushes_nothing(world):
    world.hold()

    def defect(_deadline):
        raise RuntimeError(f"an answer of the API with {OLD}")

    world.loop._reader = defect
    assert world.run(121) == []
    assert len(texts(world)) == 1
    assert "RuntimeError" in texts(world)[0] and "in defect" in texts(world)[0]
    world.loop._reader = world.read
    assert world.run(1) == [(0, "collect")]


def test_a_defect_in_a_turn_does_not_end_the_loop(world):
    world.hold()
    world.reading["pods"]["items"][0]["planted"] = OLD.encode()  # not JSON
    assert world.run(61) == [(0, "collect"), (60, "collect")]
    assert len(texts(world)) == 1 and "TypeError" in texts(world)[0]


def test_a_section_that_was_not_read_is_not_sent(world):
    world.hold()
    del world.reading["volumes"]
    world.run(1)
    assert "volumes" not in world.last_body()


def test_a_push_past_8_mb_is_not_sent(world):
    world.hold()
    world.reading["pods"]["items"] = ["a" * 1024] * 8192
    assert world.run(61) == [(0, "collect"), (60, "collect")]
    assert world.stub.requests == []
    assert "8 MB" in texts(world)[0]


def test_the_file_of_the_liveness_probe_does_not_need_the_server(world):
    world.hold()
    world.stub.answer("collect", "network_error")
    touched = []
    sleep = world.clock.sleep

    def watch(seconds):
        touched.append(world.alive.exists())
        world.alive.unlink()
        sleep(seconds)

    world.clock.sleep = watch
    world.run(301)
    assert len(touched) >= 10 and all(touched)


def test_a_liveness_file_that_cannot_be_touched_is_said_once(world, tmp_path):
    world.hold()
    world.settings = world.settings._replace(liveness_file=str(tmp_path / "no" / "x"))
    world.start()
    world.run(121)
    assert sum("Cannot touch" in text for text in texts(world)) == 1


def test_the_same_trouble_is_said_once_an_hour(world):
    world.hold()
    world.stub.answer("collect", "503_unavailable")
    world.run(2 * HOUR)
    assert len(texts(world)) == 3


# One request


def _whole_request(connection):
    """Its body comes apart from its headers. Hanging up with a part of it
    unread resets the connection, and Windows then drops the answer."""
    got = b""
    while more := connection.recv(65536):
        got += more
        head, blank, body = got.partition(b"\r\n\r\n")
        length = re.search(rb"(?i)\r\ncontent-length: *(\d+)", head)
        if blank and len(body) >= int(length[1] if length else 0):
            break
    return got


@contextmanager
def answering(chunks, pause=0.0, until=None):
    """A server that sends these bytes to the first who connects, and hangs up
    at once, or once `until` is set."""
    listener = socket.create_server(("127.0.0.1", 0))
    got = []

    def serve():
        connection, _ = listener.accept()
        with connection:
            got.append(_whole_request(connection))
            try:
                for chunk in chunks:
                    connection.sendall(chunk)
                    time.sleep(pause)
                if until is not None:
                    until.wait(30)
            except OSError:
                pass  # it left, which is what the test is about

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{listener.getsockname()[1]}", got
    finally:
        listener.close()
        thread.join(5)


def test_an_answer_that_trickles_in_is_given_up_in_time(monkeypatch):
    """The deadline of http_body's reader is looked at every 64 KB."""
    monkeypatch.setattr(door, "CONNECT_TIMEOUT", 0.2)
    head = b"HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\n"
    begin = time.monotonic()
    with answering([head] + [b"a"] * 400, pause=0.02) as (url, _got):
        status, _headers, body = door.send("POST", url, KEY, b"", {}, 0.5, 1000)
    assert (status, body) == (200, b"")
    assert time.monotonic() - begin < 4


@pytest.mark.parametrize(
    "rest",
    [
        b"Content-Length: 9\r\n\r\ncut",
        b"Transfer-Encoding: chunked\r\n\r\n3\r\ncut\r\n",
        b"Content-Length: 1001\r\n\r\n" + b"a" * 1001,
    ],
)
def test_a_status_counts_without_its_whole_body(rest):
    with answering([b"HTTP/1.1 503 Busy\r\nRetry-After: 7\r\n" + rest]) as (url, _):
        status, headers, body = door.send("POST", url, KEY, b"", {}, 10, 1000)
    assert (status, headers["Retry-After"], body) == (503, "7", b"")


@pytest.mark.parametrize(
    "enrolled, head, wait, said",
    [
        (True, "410 Gone", DAY, "ignored in Fivenines"),
        (True, "429 Slow\r\nRetry-After: 300", 300, "HTTP 429"),
        (True, "401 No", HOUR, "no longer knows this cluster"),
        (False, "200 OK", MINUTE, "answer to enroll holds no secret"),
    ],
)
def test_a_status_counts_when_its_body_stops_in_the_middle(
    world, monkeypatch, enrolled, head, wait, said
):
    """The worker is still in the body when its time is up."""
    if enrolled:
        world.hold()
    in_the_body, over = threading.Event(), threading.Event()
    real_read, workers = door._read, []

    def read(*args):
        in_the_body.set()
        return real_read(*args)

    def bounded(call, seconds, what):
        if what != "The call to Fivenines":
            return call()
        in_the_body.clear()  # the writes of the Secret read bodies too
        workers.append(threading.Thread(target=call, daemon=True))
        workers[0].start()
        assert in_the_body.wait(30)
        raise WorkerTimeout(workers[0], seconds)

    monkeypatch.setattr(door, "_read", read)
    cut = f'HTTP/1.1 {head}\r\nContent-Length: 900\r\n\r\n{{"secret": "{OTHER}"'
    with answering([cut.encode()], until=over) as (url, _got):
        world.report_to(url)
        world.start(bounded=bounded)
        started = world.clock.now
        assert world.loop._turn(started) == started + wait
        assert workers[0].is_alive()
        over.set()
        workers[0].join(30)
    assert len(world.calls) == 1 and said in texts(world)[-1]
    assert world.loop._unsaved is False


@pytest.mark.parametrize("answer", [[b"not HTTP\r\n\r\n"], []])
def test_no_answer_at_all(answer):
    with answering(answer) as (url, _got):
        with pytest.raises(door.NoAnswer):
            door.send("POST", url, KEY, b"", {}, 10, 1000)


BARE = {400: 60, 402: PERSON, 403: PERSON, 410: DAY, 413: 60, 422: 60}


@pytest.mark.parametrize(
    "call, status, wait",
    [(call, *row) for call in ("enroll", "collect") for row in BARE.items()]
    + [("enroll", 200, 60), ("enroll", 202, 60), ("enroll", 401, HOUR)]
    + [("collect", 200, 60), ("collect", 202, PERSON), ("collect", 401, HOUR)]
    + [("enroll", 503, 60), ("collect", 503, 60)],
)
def test_what_a_status_orders_without_a_body(call, status, wait):
    order = door.order(call, door.Answer(status, {}, 0), KEY)
    assert order.wait == wait and not order.push and order.secret is None


def test_a_netrc_never_replaces_the_credential(tmp_path, monkeypatch):
    (tmp_path / ".netrc").write_text("machine 127.0.0.1 login a password b\n")
    monkeypatch.setenv("HOME", str(tmp_path))
    ok = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n"
    with answering([ok]) as (url, got):
        assert door.send("POST", url, KEY, b"{}", {}, 10, 1000)[2] == b"ok"
    assert f"Authorization: Bearer {KEY}".encode() in got[0]
    assert got[0].endswith(b"\r\n\r\n{}")


def test_our_server_goes_through_the_proxy_and_the_cluster_does_not(world, monkeypatch):
    no = b"HTTP/1.1 503 Unavailable\r\nContent-Length: 0\r\n\r\n"
    with answering([no]) as (proxy, got):
        for name in ("HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY"):
            monkeypatch.setenv(name, proxy.replace("//", f"//user:{OTHER}@"))
        tls = ssl.create_default_context()
        world.report_to("https://api.example.test", tls=tls)
        world.run(1)
    assert got[0].startswith(b"CONNECT api.example.test:443 ")
    assert KEY.encode() not in got[0]  # that travels inside the tunnel
    assert world.api.patches == [["tried_at"]]


def test_plain_http_to_this_machine_never_meets_a_proxy(world, monkeypatch):
    with answering([]) as (proxy, got):
        for name in ("HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY"):
            monkeypatch.setenv(name, proxy)
        world.hold()
        world.run(1)
        assert world.answers() == ["collect_200_stored"] and got == []
        socket.create_connection(("127.0.0.1", int(proxy.split(":")[-1]))).close()


def test_a_proxy_that_does_not_answer_is_not_quoted(world, monkeypatch):
    with socket.create_server(("127.0.0.1", 0)) as closed:
        port = closed.getsockname()[1]
    monkeypatch.setenv("HTTPS_PROXY", f"http://user:{OTHER}@127.0.0.1:{port}")
    world.report_to("https://api.example.test")
    world.hold()
    world.run(1)
    assert "ProxyError" in texts(world)[0]


def test_what_goes_on_the_wire(monkeypatch):
    sent = {}

    def send(method, url, credential, data, headers, *_args, **options):
        sent.update(url=url, data=data, headers=headers)
        return 200, {}, b"{}"

    monkeypatch.setattr(door, "send", send)
    door.post("https://api.example.test", "collect", KEY, {"a": 1}, 10)
    assert sent["url"] == "https://api.example.test/kubernetes/v1/collect"
    assert json.loads(gzip.decompress(sent["data"])) == {"a": 1}
    assert sent["headers"] == {
        "Content-Type": "application/json",
        "Content-Encoding": "gzip",
    }


def _certificate(directory):
    """A self-signed certificate for 127.0.0.1."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "example")])
    now = datetime.datetime.now(datetime.timezone.utc)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(
            x509.SubjectAlternativeName(
                [x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]
            ),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    pem = serialization.Encoding.PEM
    (directory / "ca.crt").write_bytes(certificate.public_bytes(pem))
    (directory / "key.pem").write_bytes(
        key.private_bytes(
            pem,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )


def _over_tls(server, directory):
    """Have `server` answer over TLS, with a certificate made there."""
    _certificate(directory)
    kubernetes_api.over_tls(server, directory / "ca.crt", directory / "key.pem")


def test_the_pods_token_goes_only_to_the_api_of_the_cluster(world, monkeypatch):
    for name in ("HTTPS_PROXY", "ALL_PROXY"):
        monkeypatch.setenv(name, "http://192.0.2.1:9")  # nobody is there
    account = Path(world.settings.service_account)
    _over_tls(world.api.server, account)
    url = world.settings.kubernetes_url.replace("http:", "https:")
    kept = vault.Vault(world.settings._replace(kubernetes_url=url))
    assert kept.save(OLD, UID, set(), WHEN, 10) is None
    assert world.api.held() == OLD
    world.api.requests.clear()
    _certificate(account)  # another one: that API is not the cluster's
    monkeypatch.setenv("API_URL", "fivenines.example.test")
    # Nothing about API_CA_FILE: that is for our server.
    with pytest.raises(vault.VaultError, match="SSLCertVerificationError$"):
        kept.save(OTHER, UID, set(), WHEN, 10)
    assert world.api.requests == []


def test_a_server_with_an_authority_of_its_own(world, environ, tmp_path):
    _over_tls(world.stub._server, tmp_path)
    environ["API_URL"] = world.stub.url.replace("http:", "https:")
    stored = ["collect_200_stored"]
    for ca_file, answers in (("", []), (str(tmp_path / "ca.crt"), stored)):
        environ["API_CA_FILE"] = ca_file
        found = settings.from_env()
        world.report_to(found.url, tls=found.tls)
        world.hold()
        world.run(1)
        assert world.answers() == answers
    assert texts(world)[0].endswith(
        "SSLCertVerificationError. The server's certificate is signed by an "
        "authority this image does not know: give the certificate of that "
        "authority with API_CA_FILE"
    )


# Where the key and the secret may go

ELSEWHERE = "https://old.example.test:8443"
FIX = r"kubectl -n fivenines patch secret fivenines-agent -p '([^']*)'"


def ended(world, seconds):
    """The calls of a process that ends by itself within `seconds`."""
    begin, before = world.clock.now, len(world.calls)
    world.clock.until = begin + seconds
    world.loop.run()
    return [(call, credential) for _, call, credential in world.calls[before:]]


def kept_for(world, address):
    """The cluster enrolled in the server at `address`."""
    world.hold()
    world.api.field("api-url", address)
    world.api.sync()


@pytest.mark.parametrize("answer", ["401_unauthorized", "402_subscription_inactive"])
def test_a_new_key_for_a_new_address_waits_for_the_new_process(world, answer):
    """Both change in one write, under a process that knows the address before.
    The next one starts with the new address, and does not end."""
    world.key_file.write_text(OLD)
    world.stub.answer("enroll", answer, times=50)

    begin = world.clock.now

    def change():
        world.key_file.write_text(KEY)
        world.beside.write_text(ELSEWHERE)

    at(world, {90: change})
    called = ended(world, HOUR)
    assert called and set(called) == {("enroll", OLD)}
    assert world.clock.now - begin >= 90 + loop.MOVED_SECONDS
    [last] = texts(world, "warn")[-1:]
    assert ELSEWHERE in last and world.stub.url in last and "start it again" in last

    world.stub.clear()  # the next process, and the address beside the key is its own
    world.beside.write_text(world.stub.url)
    world.start()
    assert world.run(1) == [(0, "enroll"), (0, "collect")]
    assert ("enroll", KEY) in [call[1:] for call in world.calls]


def test_a_file_behind_the_address_is_waited_for(world):
    """A mounted file is renewed later than what a process starts with."""
    world.beside.write_text(ELSEWHERE)
    at(world, {90: lambda: world.beside.write_text(world.stub.url)})
    assert world.run(121) == [(120, "enroll"), (120, "collect")]
    assert "not enrolling" in texts(world, "error")[0]


@pytest.mark.parametrize("beside", [None, "", "not an address", "\xff", ELSEWHERE])
def test_a_key_without_this_address_is_never_sent(world, beside):
    if beside is None:
        world.beside.unlink()
    else:
        world.beside.write_bytes(beside.encode("latin-1"))
    if beside == "\xff":  # it cannot be read: it may be any
        assert world.run(HOUR) == []
    else:
        assert ended(world, HOUR) == []
    assert world.api.submitted == []


def test_a_credential_without_an_address_goes_nowhere():
    """The Linux agent has a default server. This one has none."""
    assert not vault.may_go(None, settings.address(env.api_url()))
    for path in (ROOT / "fivenines_agent/cluster").glob("*.py"):
        text = path.read_text(encoding="utf-8")
        assert "api_url(" not in text and '"api.fivenines.io' not in text, path


@pytest.mark.parametrize(
    "beside, same",
    [
        ("https://monitoring.example.com", True),
        ("https://monitoring.example.com:443", True),
        ("https://monitoring.example.com/", True),
        ("https://Monitoring.EXAMPLE.com", True),
        ("HTTPS://monitoring.example.com.:0443/", True),
        ("monitoring.example.com\n", True),
        ("https://monitoring.example.com:8443", False),
        ("https://monitoring.example.com.example.net", False),
        ("https://monitoring.example.org", False),
        ("https://m\u00f6nitoring.example.com", False),
        ("https://\u2603\u00df.example.com", False),
        ("https://user@monitoring.example.com", False),
        ("https://monitoring.example.com/other", False),
        ("", False),
    ],
)
def test_one_address_has_many_spellings(world, tmp_path, beside, same):
    """For the key as for the secret."""
    url = settings.address("https://monitoring.example.com")
    assert vault.may_go(beside, url) is same
    world.api.field("secret", OLD)
    world.api.field("api-url", beside)
    world.api.sync()
    kept = vault.Vault(world.settings._replace(url=url))
    for look in (kept.read, lambda: kept.try_write(WHEN, 10)):
        if same:
            assert look() == OLD
        else:
            with pytest.raises(vault.Elsewhere):
                look()


@pytest.mark.parametrize(
    "given", ["https://[2001:DB8:0::1]", "https://[2001:db8::1]:443"]
)
def test_an_ipv6_address_has_many_spellings_too(given):
    assert settings.address(given) == "https://[2001:db8::1]:443"


@pytest.mark.parametrize("again", [False, True])
def test_a_server_that_moved_gets_its_cluster_back_with_one_command(world, again):
    """The agent stays, sends nothing, and says the command. Nobody has to start
    it again, and nothing is lost when somebody does."""
    kept_for(world, ELSEWHERE)
    assert world.run(HOUR) == []
    assert world.api.submitted == []
    assert world.alive.stat().st_mtime  # touched: the probe finds it alive
    [said] = set(texts(world))
    assert ELSEWHERE in said and world.stub.url in said and "nothing is sent" in said

    [data] = re.findall(FIX, said)
    [(field, value)] = json.loads(data)["stringData"].items()
    world.api.field(field, value)
    world.api.sync()
    if again:
        world.start()
    calls = world.run(121)
    assert [call for _, call in calls] == ["collect"] * len(calls) and len(calls) > 1
    assert {credential for *_, credential in world.calls} == {OLD}


def test_the_probe_of_an_agent_that_says_nothing_is_green(world):
    """Its file is touched all along, never more than a slice apart."""
    kept_for(world, ELSEWHERE)
    touched = []
    touch = world.loop._touch
    world.loop._touch = lambda: (touch(), touched.append(world.clock.now))
    world.run(HOUR)
    assert max(b - a for a, b in zip(touched, touched[1:])) <= loop.SLICE


def new_key(world, secret, address=None):
    """The command of a cluster's page: both fields, or the secret alone."""
    world.api.field("secret", secret)
    if address:
        world.api.field("api-url", address)
    else:
        world.api.data.pop("api-url", None)
        (world.api.mounted / "api-url").unlink()
    world.api.sync()


@pytest.mark.parametrize("address", [ELSEWHERE, None])
@pytest.mark.parametrize("again", [False, True])
def test_a_secret_of_another_server_stops_all(world, address, again):
    """Pasted under a process that still reports to the one before."""
    world.hold()
    at(world, {90: lambda: new_key(world, OTHER, address)})
    world.run(100)
    assert len(world.calls) == 2
    if again:
        world.start()
    assert world.run(HOUR) == []
    [said] = set(texts(world, "error"))  # again each hour
    there = address or "a server it does not name (no field api-url)"
    assert (
        f"Secret fivenines-agent is for {there}, and" in said and world.stub.url in said
    )
    # The two agree: it goes on by itself.
    new_key(world, OLD, world.stub.url)
    assert world.run(MINUTE + 1)[0][1] == "collect"
    assert {credential for *_, credential in world.calls} == {OLD}


@pytest.mark.parametrize(
    "refused, wait", [("401_unauthorized", HOUR), ("410_ignored", 24 * HOUR)]
)
def test_the_end_of_a_wait_sends_nothing_to_the_server_before(world, refused, wait):
    world.hold()
    world.stub.answer("collect", refused, times=1)
    at(world, {100: lambda: new_key(world, OTHER, ELSEWHERE)})
    assert world.run(wait + HOUR) == [(0, "collect")]
    new_key(world, OLD, world.stub.url)
    assert world.run(MINUTE + 1)[0][1] == "collect"


def test_an_address_with_an_accent(world):
    """The same one in the file, in the API's answer and in the environment."""
    accented = "https://m\u00fcnchen.example"
    assert settings.address(accented) == "https://xn--mnchen-3ya.example:443"
    world.api.field("secret", OLD)
    world.api.field("api-url", accented)
    world.api.sync()
    kept = vault.Vault(world.settings._replace(url=settings.address(accented)))
    assert kept.read() == kept.try_write(WHEN, 10) == OLD


def test_another_secret_for_the_same_server_is_used(world):
    world.hold()
    world.stub.revoke()
    world.stub.add_cluster(OTHER)
    at(world, {100: lambda: new_key(world, OTHER, world.stub.url)})
    assert world.run(121) == [(0, "collect"), (120, "collect")]
    assert world.calls[-1][2] == OTHER


def test_a_secret_of_another_server_found_while_enrolling_stays(world):
    """The mounted file does not show it yet."""
    world.api.field("secret", OTHER)
    world.api.field("api-url", ELSEWHERE)
    assert world.run(HOUR) == []
    assert world.api.held() == OTHER
    assert ELSEWHERE in texts(world, "error")[0]


def test_a_secret_of_another_server_is_never_written_over(world):
    """Somebody puts it there between the answer to an enroll and its write."""

    def meanwhile():
        if world.api.submitted[-1].get("secret"):
            world.api.field("secret", OTHER)
            world.api.field("api-url", ELSEWHERE)
            world.api.version += 1
            world.api.before = lambda: None

    world.api.before = meanwhile
    assert world.run(HOUR) == [(0, "enroll")]
    assert world.api.held() == OTHER
    # The one it was given is still there, in memory, once they agree.
    given = world.stub.secrets()[0]
    world.api.field("api-url", world.stub.url)
    world.api.field("secret", "")
    world.api.sync()
    assert world.run(MINUTE + 1)[0][1] == "collect"
    assert world.api.held() == world.calls[-1][2] == given


def test_a_refused_secret_does_not_give_way_to_one_of_another_server(world):
    world.hold()
    world.stub.revoke()

    def other():
        world.api.field("secret", OTHER)
        world.api.field("api-url", ELSEWHERE)
        world.api.sync()

    at(world, {100: other})
    assert world.run(HOUR) == [(0, "collect")]
    assert any(ELSEWHERE in text for text in texts(world, "error"))


def test_an_address_that_is_no_text_is_no_address(world):
    world.hold()
    world.api.data["api-url"] = base64.b64encode(b"\xff\xfe").decode()
    with pytest.raises(vault.Elsewhere, match="that cannot be read"):
        vault.Vault(world.settings).try_write(WHEN, 10)


@pytest.mark.skipif(sys.platform == "win32", reason="Kubernetes mounts by links")
@pytest.mark.parametrize("missing", ["links", "file"])
@pytest.mark.parametrize("which", ["key", "secret"])
def test_two_files_are_read_of_one_version(world, monkeypatch, which, missing):
    """As Kubernetes changes them: another directory, the link `..data` to it,
    then the links of new files. What a version lacks is not what it has lost."""
    directory = world.key_file.parent / "mounted"

    def mount(version, credential):
        (directory / version).mkdir(parents=True)
        (directory / version / which).write_text(credential)
        (directory / version / "api-url").write_text(world.stub.url)
        (directory / "new").symlink_to(version)
        (directory / "new").replace(directory / "..data")

    mount("..1", OTHER)
    (directory / which).symlink_to(f"..data/{which}")  # that of api-url comes last
    real, turned = vault.read_address, []

    def read_address(version):
        if missing == "file" and not turned:
            turned.append(True)
            mount("..2", OLD)
            (directory / "..1/api-url").unlink()  # the one before is being deleted
        return real(version)

    for module in (vault, loop):
        monkeypatch.setattr(module, "read_address", read_address)
    if which == "key":
        world.settings = world.settings._replace(key_file=str(directory / which))
    else:
        world.settings = world.settings._replace(secret_dir=str(directory))
    world.start()
    found = world.loop._key() if which == "key" else world.loop._vault.read()
    assert found == (OLD if missing == "file" else OTHER)


# The settings


SETTINGS = (
    "API_URL",
    "API_CA_FILE",
    "NODE_NAME",
    "CLUSTER_NAME",
    "CHART_VERSION",
    "KEY_FILE",
    "SECRET_DIR",
    "SECRET_NAME",
    "LIVENESS_FILE",
    "SERVICE_ACCOUNT_DIR",
    settings.SKIP_VERIFY,
    "KUBERNETES_SERVICE_HOST",
    "KUBERNETES_SERVICE_PORT",
)


@pytest.fixture
def environ(tmp_path):
    """The environment of a pod, put back after."""
    (tmp_path / "namespace").write_text("fivenines\n")
    with mock.patch.dict(os.environ):
        for name in SETTINGS:
            os.environ.pop(name, None)
        os.environ.update(
            NODE_NAME="shop-1",
            KUBERNETES_SERVICE_HOST="192.0.2.1",
            SERVICE_ACCOUNT_DIR=str(tmp_path),
            API_URL="https://api.fivenines.io",
        )
        yield os.environ


def test_the_settings_by_default(environ, tmp_path, monkeypatch):
    del environ["SERVICE_ACCOUNT_DIR"]
    monkeypatch.setattr(settings, "SERVICE_ACCOUNT", str(tmp_path))
    found = settings.from_env()
    assert found.tls.check_hostname and found.tls.verify_mode == ssl.CERT_REQUIRED
    assert found == settings.Settings(
        url="https://api.fivenines.io:443",
        tls=found.tls,
        node="shop-1",
        cluster_name=None,
        chart_version=None,
        key_file="/etc/fivenines/key/key",
        secret_dir="/etc/fivenines/secret",
        secret_name="fivenines-agent",
        namespace="fivenines",
        kubernetes_url="https://192.0.2.1:443",
        service_account=str(tmp_path),
        verify_kubelets=True,
        liveness_file="/run/fivenines/alive",
    )


def test_the_settings_given(environ):
    environ.update(
        API_URL=" https://fivenines.example.test:8443/ ",
        CLUSTER_NAME=" shop\n" + "x" * 300,
        CHART_VERSION="1.0.0",
        KUBERNETES_SERVICE_HOST="2001:db8::1",
        KUBERNETES_SERVICE_PORT="6443",
    )
    found = settings.from_env()
    assert found.url == "https://fivenines.example.test:8443"
    assert found.cluster_name == "shop " + "x" * 250
    assert found.chart_version == "1.0.0"
    assert found.kubernetes_url == "https://[2001:db8::1]:6443"


@pytest.mark.parametrize(
    "host, port, url",
    [
        ("192.0.2.1", None, "https://192.0.2.1:443"),
        ("2001:db8::1", "6443", "https://[2001:db8::1]:6443"),
        ("[2001:db8::1]", None, "https://[2001:db8::1]:443"),
        ("kubernetes.default.svc", "6443", "https://kubernetes.default.svc:6443"),
    ],
)
def test_the_api_server_of_the_cluster(environ, tmp_path, host, port, url):
    """The same for what reads the cluster and for what keeps the secret."""
    environ["KUBERNETES_SERVICE_HOST"] = host
    # Not this one, which stays when somebody changes the two above.
    environ["KUBERNETES_SERVICE_PORT_HTTPS"] = "443"
    if port:
        environ["KUBERNETES_SERVICE_PORT"] = port
    found = settings.from_env()
    assert found.kubernetes_url == url
    reader = reading.Reader.of(found)
    assert (reader.server.url, reader.own_node) == (url, "shop-1")
    assert reader.server.token_file == str(tmp_path / "token")
    assert reader.server.ca_file == str(tmp_path / "ca.crt")


@pytest.mark.parametrize(
    "value, verify", [(None, True), ("false", True), ("1", True), ("True ", False)]
)
def test_the_setting_that_takes_any_kubelet(environ, monkeypatch, value, verify):
    logged = []
    monkeypatch.setattr(reading, "log", keep_in(logged))
    if value is not None:
        environ[settings.SKIP_VERIFY] = value
    assert reading.Reader.of(settings.from_env()).verify_kubelets is verify
    assert [level for level, _ in logged] == ([] if verify else ["warn"])
    # What that token opens is not only reading.
    assert all("changes the Secret" in text for _, text in logged)


@pytest.mark.parametrize(
    "given, url",
    [
        ("example.test", "https://example.test:443"),
        ("example.test:8443", "https://example.test:8443"),
        ("[2001:db8::1]:8443", "https://[2001:db8::1]:8443"),
        ("127.0.0.1:3000", "https://127.0.0.1:3000"),
        ("localhost:3000", "http://localhost:3000"),
        ("https://localhost", "https://localhost:443"),
        ("http://127.0.0.1:3000", "http://127.0.0.1:3000"),
        ("http://[::1]:3000", "http://[::1]:3000"),
    ],
)
def test_an_address(environ, given, url):
    environ["API_URL"] = given
    assert settings.from_env().url == url


# The refused addresses that hold a scheme, a host and a port and nothing else:
# the only ones the message quotes.
SHOWN = (
    "http://example.test",
    "http://192.0.2.1",
    "http://localhost.example.test",
    "https://example.test:0",
)


@pytest.mark.parametrize(
    "url",
    [
        "",
        " ",
        "ftp://example.test",
        "http://example.test",
        "http://192.0.2.1",
        "http://localhost.example.test",
        "http://127.0.0.1@example.test",
        "example.test/planted",
        "example test",
        "https://example.test:0",
        "https://",
        "https://user:planted@example.test",
        "https://example.test/?key=planted",
        "https://example.test/#planted",
        "https://example.test:port",
        "https://[planted",
        "it's 'planted' here",
        "planted\n'",
    ],
)
def test_an_address_that_is_not_a_servers(environ, url):
    environ["API_URL"] = url
    shown = f"'{url}' " if url in SHOWN else ""
    why = f"^API_URL {re.escape(shown)}[a-z][^']*; expected host"
    with pytest.raises(ValueError, match=why) as raised:
        settings.from_env()
    assert "planted" not in str(raised.value)


@pytest.mark.parametrize("content", [None, "", "not a certificate", "cut"])
def test_an_authority_that_cannot_be_used(environ, tmp_path, content):
    path = tmp_path / "authority"
    if content == "cut":
        _certificate(tmp_path)
        content = (tmp_path / "ca.crt").read_text()[:-40]
    if content is not None:
        path.write_text(content)
    environ.update(API_URL="example.test", API_CA_FILE=str(path))
    with pytest.raises(ValueError, match="API_CA_FILE"):
        settings.from_env()


def test_the_authority_beside_the_key(environ, tmp_path):
    """In the Secret that the pod waits for, so there from the first start."""
    _certificate(tmp_path)
    beside = tmp_path / "mounted" / "authority" / "ca.crt"
    beside.parent.mkdir(parents=True)
    key_file = beside.parent.parent / "key"
    environ.update(API_URL="example.test", KEY_FILE=str(key_file))
    # Kubernetes mounts the address with it, and alone when there is none.
    (beside.parent / "api-url").write_text("https://Example.test/\n")

    def known():
        return settings.from_env().tls.cert_store_stats()["x509"]

    without = known()
    beside.write_bytes((tmp_path / "ca.crt").read_bytes())
    assert known() == without + 1

    # A file of another name is the one that a person chose.
    beside.write_text("not a certificate")
    environ["API_CA_FILE"] = str(tmp_path / "ca.crt")
    assert known() == without + 1
    del environ["API_CA_FILE"]
    with pytest.raises(ValueError, match="^the authority '.*' is not a certificate"):
        settings.from_env()


@pytest.mark.parametrize(
    "beside,said",
    [
        ("old.example.test", "https://old.example.test:443"),
        ("https://", "an address that cannot be read"),
        (None, "a server it does not name (no field api-url)"),
    ],
)
def test_the_authority_of_another_server(environ, tmp_path, beside, said):
    """The key's Secret changed while the pod started: its environment is of one
    version, its files of another. The next start has both of one."""
    _certificate(tmp_path)
    mounted = tmp_path / "mounted" / "authority"
    mounted.mkdir(parents=True)
    (tmp_path / "ca.crt").rename(mounted / "ca.crt")
    if beside is not None:
        (mounted / "api-url").write_text(beside)
    environ.update(API_URL="example.test", KEY_FILE=str(mounted.parent / "key"))
    why = f"for {said}, and this process reports to https://example.test:443: ending"
    with pytest.raises(ValueError, match=re.escape(why)):
        settings.from_env()
    (mounted / "api-url").write_text("example.test")
    settings.from_env()
    (mounted / "api-url").write_bytes(b"\xff\xfe")
    with pytest.raises(ValueError, match="for an address that cannot be read"):
        settings.from_env()

    # The authority of the new server is not there yet: not to start without it.
    (mounted / "ca.crt").unlink()
    (mounted / "api-url").write_text("old.example.test")
    with pytest.raises(ValueError, match="holds is for https://old.example.test:443,"):
        settings.from_env()


@pytest.mark.skipif(sys.platform == "win32", reason="Kubernetes mounts by links")
def test_an_authority_beside_the_key_that_cannot_be_read(environ, tmp_path):
    """It is not one that is not there."""
    mounted = tmp_path / "mounted" / "authority"
    mounted.mkdir(parents=True)
    (mounted / "api-url").write_text("example.test")
    environ.update(API_URL="example.test", KEY_FILE=str(mounted.parent / "key"))
    settings.from_env()
    (mounted / "ca.crt").symlink_to(tmp_path / "gone")
    with pytest.raises(ValueError, match="^the authority .* cannot be read"):
        settings.from_env()

    def refused(path, *_args, **_options):
        raise PermissionError(13, "Permission denied", path)

    with pytest.MonkeyPatch.context() as patched:
        patched.setattr(settings.os, "lstat", refused)
        with pytest.raises(ValueError, match="^the authority .* cannot be read"):
            settings.from_env()


@pytest.mark.skipif(sys.platform == "win32", reason="Kubernetes mounts by links")
@pytest.mark.parametrize("when", ["before", "after"])
def test_the_authority_and_its_address_are_of_one_version(
    environ, tmp_path, monkeypatch, when
):
    """Kubernetes takes the version away that the agent is reading: an authority
    that is missing there is not one that the Secret lacks, and one that was read
    there is no longer trusted."""
    _certificate(tmp_path)
    directory = tmp_path / "mounted"

    def mount(version):
        inside = directory / version / "authority"
        inside.mkdir(parents=True)
        (inside / "ca.crt").write_bytes((tmp_path / "ca.crt").read_bytes())
        (inside / "api-url").write_text("example.test")
        (directory / "new").symlink_to(version)
        (directory / "new").replace(directory / "..data")

    environ.update(API_URL="example.test", KEY_FILE=str(directory / "key"))
    without = settings.from_env().tls.cert_store_stats()["x509"]
    mount("..1")
    real, read = settings.add_ca_file, []

    def add_ca_file(context, path):
        def turn():
            if len(read) == 1:
                mount("..2")
                (directory / "..1/authority/ca.crt").unlink()

        read.append((context, Path(path).parent.parent.name))
        if when == "before":
            turn()
        real(context, path)
        if when == "after":
            turn()

    monkeypatch.setattr(settings, "add_ca_file", add_ca_file)
    tls = settings.from_env().tls
    assert tls.cert_store_stats()["x509"] == without + 1
    assert [name for _, name in read] == ["..1", "..2"]
    assert [name for context, name in read if context is tls] == ["..2"]


def test_an_authority_only_adds_to_the_usual_ones(environ, tmp_path):
    _certificate(tmp_path)
    usual = settings.from_env().tls.get_ca_certs(binary_form=True)
    environ.update(API_URL="example.test", API_CA_FILE=str(tmp_path / "ca.crt"))
    found = settings.from_env().tls
    assert found.check_hostname and found.verify_mode == ssl.CERT_REQUIRED
    assert usual and set(usual) <= set(found.get_ca_certs(binary_form=True))


@pytest.mark.parametrize("name", ["API_URL", "NODE_NAME", "KUBERNETES_SERVICE_HOST"])
def test_a_setting_that_is_missing(environ, name):
    del environ[name]
    with pytest.raises(ValueError, match=name):
        settings.from_env()


def test_a_pod_without_a_service_account(environ, tmp_path):
    (tmp_path / "namespace").unlink()
    with pytest.raises(ValueError, match="service account"):
        settings.from_env()


# With the reading


@pytest.fixture
def cluster(world, tmp_path):
    """The API server of a small cluster, and the kubelet of its one node."""
    directory = tmp_path / "cluster"
    directory.mkdir()
    kubernetes_api.certificates(directory)
    (directory / "namespace").write_text("fivenines")
    world.credentials.add(kubernetes_api.TOKEN)
    with kubernetes_api.KubernetesApi(directory) as running:
        one_of_each(running)
        running.lists["nodes"] = [k.node(**running.kubelet)]
        running.summary = k.summary()
        yield running


def _is_the_cluster(body):
    assert body["cluster"]["uid"] == kubernetes_api.uid("cluster")
    assert [node["name"] for node in body["nodes"]["items"]] == ["shop-1"]
    assert body["nodes"]["items"][0]["usage"]["cpu_millis"] == 412
    assert {body[name]["status"] for name in loop.SECTIONS} == {"ok"}
    assert k.PLANTED not in json.dumps(body)


@pytest.mark.parametrize("length", [4097, 60_000])
def test_a_long_token_of_the_service_account(world, cluster, length):
    """What reads the cluster takes it: what keeps the secret does too."""
    world.token = "t" * length
    account = Path(world.settings.service_account)
    (account / "token").write_text(world.token)
    (account / "ca.crt").write_bytes((cluster.directory / "ca.crt").read_bytes())
    reader = reading.Reader.of(world.settings._replace(kubernetes_url=cluster.url))
    world.start(lambda _deadline: reader.read(time.monotonic() + 30))
    assert world.run(1) == [(0, "enroll"), (0, "collect")]
    _is_the_cluster(world.last_body())
    sent = {headers["Authorization"] for *_, headers in cluster.requests}
    assert sent == {f"Bearer {world.token}"}


def test_what_is_read_enrolls_and_is_pushed(world, cluster):
    """The stub holds each body to its schema, and refuses the others."""
    reader = reading.Reader(cluster.server, "shop-1")
    # The loop's clock is false, and the reading's is not.
    world.start(lambda _deadline: reader.read(time.monotonic() + 30))
    assert world.run(61) == [(0, "enroll"), (0, "collect"), (60, "collect")]
    enrolled = world.last_body("enroll")
    assert enrolled["cluster"]["name"] == "shop-1"
    assert (enrolled["nodes_total"], len(enrolled["nodes"])) == (1, 1)
    _is_the_cluster(world.last_body())


def _half_an_answer(over):
    """An answer whose headers come a byte at a time: no timeout ends it."""

    def answer(handler):
        handler.close_connection = True
        handler.wfile.write(b"HTTP/1.1 200 OK\r\nX-A: ")
        while not over.wait(0.02):
            handler.wfile.write(b"a")
            handler.wfile.flush()

    return answer


def test_a_call_to_the_cluster_that_never_ends(world, cluster, monkeypatch):
    """The reading comes back in time, each time, with nothing: only the file
    of the liveness probe has the pod restarted."""
    monkeypatch.setattr(reading, "_LAST_WORK", 0)
    over = threading.Event()
    cluster.fail("nodes", _half_an_answer(over))
    reader = reading.Reader(cluster.server, "shop-1")
    seconds = [1]
    world.hold()
    world.start(
        lambda _deadline: reader.read(time.monotonic() + seconds[0]),
        left_behind=lambda: reader.left_behind,
    )
    try:
        world.run(181)
        asked = len(cluster.requests)
        stuck = reader.left_behind
        assert stuck.is_alive() and world.alive.exists()
        world.alive.unlink()
        world.run(61)
        assert not world.alive.exists()
        assert sum("API is stuck" in text for text in texts(world)) == 1
        # Nothing was asked behind it.
        assert len(cluster.requests) == asked
        assert world.last_body()["nodes"]["error"] == "deadline"
    finally:
        over.set()
    stuck.join(30)
    del cluster.answers[reading.PATHS["nodes"]]
    seconds[0] = 30
    world.run(61)
    assert world.alive.exists()
    _is_the_cluster(world.last_body())


def test_a_reading_cut_by_the_loops_own_deadline(world, cluster, monkeypatch):
    """What it has is pushed, not nine sections that say nothing was read."""
    monkeypatch.setattr(reading, "_LAST_WORK", 0.2)
    monkeypatch.setattr(loop, "READING_SECONDS", 3)
    over = threading.Event()
    cluster.fail("statefulsets", _half_an_answer(over))
    world.hold()
    reader = reading.Reader(cluster.server, "shop-1")
    try:
        # The two halves share the clock of the machine.
        world.loop = loop.Loop(world.settings, reader.read, lambda: reader.left_behind)
        world.loop._turn(time.monotonic())
    finally:
        over.set()
    body = world.last_body()
    assert body["cluster"]["uid"] == kubernetes_api.uid("cluster")
    found = {
        name: (body[name]["status"], body[name].get("error")) for name in loop.SECTIONS
    }
    assert found["nodes"] == found["deployments"] == ("ok", None)
    assert found["statefulsets"] == ("error", "deadline")


# The entry point


@pytest.fixture
def process(monkeypatch):
    """main() without touching this process's signals."""
    handlers = {}
    monkeypatch.setattr(entry.signal, "signal", handlers.__setitem__)
    # The thread that waits for a signal would outlive the test.
    monkeypatch.setattr(threading.Thread, "start", lambda _self: None)
    # None of these is there on Windows.
    for name, instead in (
        ("pthread_sigmask", lambda *_: None),
        ("sigwait", None),
        ("SIG_BLOCK", 0),
    ):
        monkeypatch.setattr(entry.signal, name, instead, raising=False)
    logged = []
    monkeypatch.setattr(entry, "log", keep_in(logged))
    return handlers, logged


def test_a_pod_not_set_up_ends_with_the_reason(process, environ, monkeypatch):
    handlers, logged = process
    del environ["NODE_NAME"]
    given = {}
    stdout = types.SimpleNamespace(reconfigure=lambda **options: given.update(options))
    monkeypatch.setattr(sys, "stdout", stdout)
    assert entry.main() == 1
    assert logged[0][0] == "critical" and "NODE_NAME" in logged[0][1]
    assert handlers[signal.SIGTERM] is handlers[signal.SIGINT] is entry._stop
    assert given == {"line_buffering": True}


def test_a_loop_that_ends_ends_the_process(process, environ, monkeypatch):
    def run(self):
        raise RuntimeError(OLD)

    monkeypatch.setattr(entry.Loop, "run", run)
    assert entry.main() == 1
    _handlers, logged = process
    assert "on node shop-1, for " in logged[0][1]
    assert "RuntimeError" in logged[-1][1] and OLD not in logged[-1][1]


def test_a_signal_ends_the_process_at_once(monkeypatch):
    codes = []
    monkeypatch.setattr(entry.os, "_exit", codes.append)
    entry._stop(signal.SIGTERM, None)
    assert codes == [0]
    awaited = []
    monkeypatch.setattr(entry.signal, "sigwait", awaited.append, raising=False)
    entry._stop_on_a_signal()
    assert codes == [0, 0] and signal.SIGTERM in awaited[0]


AGENT = """
import json, os, signal, sys, time, types
from fivenines_agent.cluster import __main__ as entry
def deaf(self):
    signal.pthread_sigmask(signal.SIG_BLOCK, [signal.SIGTERM, signal.SIGINT])
    print("reading", flush=True)
    time.sleep(60)
if os.environ.get("DEAF"):
    entry.Loop.run = deaf
def read(deadline):
    print("reading", flush=True)
    if os.environ.get("BLOCK"):
        time.sleep(60)
    return json.load(open(os.environ["READING"]))
reader = types.SimpleNamespace(read=read, left_behind=None, no_thread=False)
entry.Reader = types.SimpleNamespace(of=lambda _settings: reader)
sys.exit(entry.main())
"""


def _agent(world, tmp_path, url, how=("-c", AGENT), **environ):
    world.api.address = url
    world.hold()
    (Path(world.settings.service_account) / "namespace").write_text("fivenines")
    (tmp_path / "reading.json").write_text(json.dumps(world.reading))
    agent = subprocess.Popen(
        [sys.executable, *how],
        cwd=ROOT,
        env={
            "PATH": os.environ["PATH"],
            "SERVICE_ACCOUNT_DIR": world.settings.service_account,
            "READING": str(tmp_path / "reading.json"),
            "NODE_NAME": "shop-1",
            "KUBERNETES_SERVICE_HOST": "127.0.0.1",
            "API_URL": url,
            "SECRET_DIR": world.settings.secret_dir,
            "KEY_FILE": world.settings.key_file,
            "LIVENESS_FILE": world.settings.liveness_file,
            **environ,
        },
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    # A line that never comes would hold the test for ever.
    agent.limit = threading.Timer(60, agent.kill)
    agent.limit.daemon = True
    agent.limit.start()
    return agent


def _stopped(agent, by=signal.SIGTERM):
    """How it ends once asked to: (code, seconds, what it wrote)."""
    begin = time.monotonic()
    agent.send_signal(by)
    try:
        out, _ = agent.communicate(timeout=20)
    finally:
        agent.limit.cancel()
        agent.kill()
    return agent.returncode, time.monotonic() - begin, out


@pytest.mark.skipif(sys.platform == "win32", reason="no SIGTERM on Windows")
@pytest.mark.parametrize("by", [signal.SIGTERM, signal.SIGINT])
@pytest.mark.parametrize("how", ["BLOCK", "DEAF"])
def test_a_signal_in_the_middle_of_a_reading(world, tmp_path, how, by):
    """DEAF: the main thread hears no signal while it waits, which is what
    happens when one comes right before the wait begins."""
    agent = _agent(world, tmp_path, world.stub.url, **{how: "1"})
    assert "Reporting to http://127.0.0.1" in agent.stdout.readline()
    assert "Kubernetes agent" in agent.stdout.readline()
    while "reading" not in (line := agent.stdout.readline()):
        assert line
    code, seconds, out = _stopped(agent, by)
    assert code == 0 and seconds < 3 and "Traceback" not in out


@pytest.mark.skipif(sys.platform == "win32", reason="no SIGTERM on Windows")
def test_sigterm_in_the_middle_of_a_push(world, tmp_path):
    with socket.create_server(("127.0.0.1", 0)) as silent:
        silent.settimeout(30)
        agent = _agent(world, tmp_path, f"http://127.0.0.1:{silent.getsockname()[1]}")
        connection, _ = silent.accept()
        with connection:
            assert connection.recv(10).startswith(b"POST")
            code, seconds, out = _stopped(agent)
    assert code == 0 and seconds < 3
    assert "Traceback" not in out and OLD not in out


@pytest.mark.skipif(sys.platform == "win32", reason="no SIGTERM on Windows")
def test_the_program_itself_reads_pushes_and_stops(world, cluster, tmp_path):
    agent = _agent(
        world,
        tmp_path,
        world.stub.url,
        ("-m", "fivenines_agent.cluster"),
        SERVICE_ACCOUNT_DIR=str(cluster.directory),
        KUBERNETES_SERVICE_PORT=str(cluster.port),
    )
    assert "Reporting to http://127.0.0.1" in agent.stdout.readline()
    assert "Kubernetes agent" in agent.stdout.readline()
    while "The server stores what the agent reads" not in (
        line := agent.stdout.readline()
    ):
        assert line
    assert world.alive.exists()
    code, seconds, out = _stopped(agent)
    assert code == 0 and seconds < 3 and "Traceback" not in out
    assert [request["call"] for request in world.stub.requests] == ["collect"]
    _is_the_cluster(world.last_body())


@pytest.mark.skipif(sys.platform == "win32", reason="no SIGTERM on Windows")
def test_sigterm_while_the_program_still_loads(world, tmp_path):
    """As process 1 of its container, a program that does not listen yet never
    ends: Kubernetes kills it 30 seconds later."""
    (tmp_path / "requests.py").write_text(
        "import signal, time\n"
        "print(callable(signal.getsignal(signal.SIGTERM)), flush=True)\n"
        "time.sleep(60)\n"
    )
    how = ("-m", "fivenines_agent.cluster")
    agent = _agent(world, tmp_path, "", how, PYTHONPATH=str(tmp_path))
    assert agent.stdout.readline() == "True\n"
    code, seconds, out = _stopped(agent)
    assert code == 0 and seconds < 3 and out == ""


def test_the_program_itself_says_why_it_cannot_start():
    # Not an empty one: Windows needs SYSTEMROOT.
    environ = {name: at for name, at in os.environ.items() if name != "NODE_NAME"}
    result = subprocess.run(
        [sys.executable, "-m", "fivenines_agent.cluster"],
        capture_output=True,
        text=True,
        cwd=ROOT,
        env=environ,
    )
    assert result.returncode == 1
    assert "NODE_NAME" in result.stdout and result.stderr == ""


def test_what_python_m_runs(process, monkeypatch):
    """In this process, for the coverage: it starts in others above."""
    monkeypatch.setattr(shutdown, "exit_now", sys.exit)
    monkeypatch.delenv("NODE_NAME", raising=False)
    monkeypatch.delitem(sys.modules, entry.__name__)
    with pytest.raises(SystemExit, match="1"):
        runpy.run_module("fivenines_agent.cluster", run_name="__main__")


# The host agent


def test_the_host_agent_never_loads_this_package():
    probe = (
        "import sys\n"
        "sys.argv = ['fivenines_agent', '--check-imports']\n"
        "from fivenines_agent.__main__ import start\n"
        "start()\n"
        "print([n for n in sys.modules if n.startswith('fivenines_agent.cluster')])\n"
    )
    result = subprocess.run(
        [sys.executable, "-c", probe], capture_output=True, text=True, cwd=ROOT
    )
    assert result.stdout.splitlines()[-1] == "[]", result.stderr


def test_this_package_never_loads_the_host_agent():
    probe = (
        "import sys, fivenines_agent.cluster.__main__\n"
        "print([n for n in ('agent', 'collectors', 'synchronizer')\n"
        "       if f'fivenines_agent.{n}' in sys.modules])\n"
    )
    result = subprocess.run(
        [sys.executable, "-c", probe], capture_output=True, text=True, cwd=ROOT
    )
    assert result.stdout.splitlines() == ["[]"], result.stderr
