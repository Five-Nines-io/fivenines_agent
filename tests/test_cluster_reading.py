"""One whole read of a cluster, against a real HTTPS server, and the schemas."""

import gc
import json
import threading
import time
import tracemalloc
import weakref

import pytest

from fivenines_agent.cluster import kubelet, reading, usage
from fivenines_agent.cluster.fit import fit
from fivenines_agent.cluster.reading import KUBE_SYSTEM, PATHS, SECTIONS, VERSION_PATH
from tests import kubernetes_objects as k
from tests.kubernetes_api import KubernetesApi, certificates, uid
from tests.kubernetes_objects import NOW, PLANTED, ago
from tests.kubernetes_stub import errors_in
from tests.test_cluster_api import trickle

AGENT = {
    "version": "1.24.0",
    "chart_version": "0.1.0",
    "run_id": "0f4c8d1e-1111-4222-8333-444455556666",
    "seq": 1,
    "node": "shop-1",
}


@pytest.fixture(scope="module")
def directory(tmp_path_factory):
    path = tmp_path_factory.mktemp("reading")
    certificates(path)
    return path


@pytest.fixture
def kubernetes(directory, monkeypatch):
    monkeypatch.setattr(reading, "_now", lambda: NOW)
    with KubernetesApi(directory) as running:
        yield running


@pytest.fixture
def lines(monkeypatch):
    """[(level, line)] of what is logged."""
    logged = []
    monkeypatch.setattr(
        reading, "log", lambda line, level="info": logged.append((level, line))
    )
    return logged


def reader_of(kubernetes):
    return reading.Reader(kubernetes.server, "shop-1")


def read(kubernetes, reader=None, budget=30):
    """A reading, once the schemas accept the push it makes and nothing
    planted is in it."""
    found = (reader or reader_of(kubernetes)).read(time.monotonic() + budget)
    cluster = dict(found["cluster"])
    del cluster["uid_error"]
    cluster["uid"] = cluster["uid"] or uid("cluster")
    push = {
        "contract": 1,
        "sent_at": ago(),
        "agent": AGENT,
        **found,
        "cluster": cluster,
    }
    assert errors_in("push", push) == []
    assert PLANTED not in json.dumps(push)
    return found


def outcome(section):
    return section["status"], section["error"]


def names(section):
    return [row["name"] for row in section["items"]]


def one_of_each(kubernetes):
    mounts = k.mounting("data-postgres-0")
    replicaset = "checkout-7c9d8b6f5d"
    kubernetes.lists.update(
        nodes=[k.node(**kubernetes.kubelet)],
        deployments=[k.deployment()],
        statefulsets=[k.statefulset()],
        daemonsets=[k.daemonset()],
        replicasets=[k.replicaset(replicaset, "checkout")],
        jobs=[
            k.job(),
            k.finished_job(
                "nightly-1",
                ago(9),
                metadata={
                    "ownerReferences": k.owned_by("CronJob", "nightly", "batch/v1")
                },
            ),
        ],
        cronjobs=[k.cronjob()],
        pods=[
            k.pod(metadata={"ownerReferences": k.owned_by("ReplicaSet", replicaset)}),
            k.pod("postgres-0", spec=mounts),
        ],
        volumes=[k.claim()],
        warnings=[k.event("BackOff", PLANTED)],
    )


def test_a_whole_read(kubernetes, lines):
    one_of_each(kubernetes)
    found = read(kubernetes)
    assert found["cluster"] == {
        "uid": uid("cluster"),
        "uid_error": None,
        "git_version": "v1.37.4+k3s1",
        "api_cert_not_after": "2099-09-14T08:12:29Z",
        "api": {"status": "ok", "error": None},
    }
    assert [name for name in found if name != "cluster"] == list(SECTIONS)
    for name in SECTIONS:
        section = found[name]
        assert outcome(section) == ("ok", None)
        assert section["read_at"] == ago()
        assert section["total"] == len(section["items"]) > 0
        assert section.get("problems_complete", True) is True
        assert ("problems_complete" in section) == (name in ("jobs", "pods"))
    owners = {row["name"]: row["owner"] for row in found["pods"]["items"]}
    assert owners == {
        "checkout-1": {
            "kind": "Deployment",
            "name": "checkout",
            "uid": uid("shop/checkout"),
        },
        "postgres-0": None,
    }
    # A CronJob's runs are in its row, and nowhere else.
    assert names(found["jobs"]) == ["migrate"]
    assert found["cronjobs"]["items"][0]["last_run"]["name"] == "nightly-1"
    assert found["volumes"]["items"][0]["usage_missing"] == "not_reported"
    assert found["volumes"]["items"][0]["node"] == "shop-1"
    assert lines == []


def test_only_the_paths_the_rights_cover_are_asked(kubernetes):
    one_of_each(kubernetes)
    read(kubernetes)
    # The same server stands for the kubelets.
    allowed = {*PATHS.values(), KUBE_SYSTEM, VERSION_PATH, kubelet.PATH}
    # What the kubelets say is not asked again.
    allowed -= {usage.METRICS_NODES, usage.METRICS_PODS}
    assert {method for method, *_rest in kubernetes.requests} == {"GET"}
    assert {path for _method, path, *_rest in kubernetes.requests} == allowed
    assert kubernetes.asked("warnings")[0]["fieldSelector"] == "type!=Normal"
    accepts = {path: headers["Accept"] for _m, path, _q, headers in kubernetes.requests}
    assert "as=PartialObjectMetadataList" in accepts[PATHS["replicasets"]]


def test_an_empty_cluster_is_really_empty(kubernetes):
    found = read(kubernetes)
    for name in SECTIONS:
        assert outcome(found[name]) == ("ok", None)
        assert (found[name]["total"], found[name]["items"]) == (0, [])


# What fails


def test_a_refused_kind_costs_its_section_alone(kubernetes, lines):
    one_of_each(kubernetes)
    kubernetes.fail("deployments", (403, {"message": PLANTED}))
    reader = reader_of(kubernetes)
    found = read(kubernetes, reader)
    assert outcome(found["deployments"]) == ("error", "forbidden")
    assert (found["deployments"]["total"], found["deployments"]["items"]) == (
        None,
        None,
    )
    assert {found[name]["status"] for name in SECTIONS} == {"ok", "error"}
    assert found["cluster"]["api"]["status"] == "ok"
    # Said once, then whispered, then said to be over.
    read(kubernetes, reader)
    del kubernetes.answers[PATHS["deployments"]]
    read(kubernetes, reader)
    assert [level for level, _line in lines] == ["error", "debug", "info"]
    assert "deployments not read" in lines[0][1]
    assert "deployments read again" in lines[2][1]
    assert PLANTED not in str(lines)


def test_a_failed_page_fails_the_whole_list(kubernetes):
    kubernetes.lists["nodes"] = [k.node(f"shop-{n}") for n in range(300)]
    first = kubernetes.respond(PATHS["nodes"], {"limit": "250"})
    kubernetes.fail("nodes", first, (500, ""))
    found = read(kubernetes)
    assert outcome(found["nodes"]) == ("error", "http_error")
    assert len(kubernetes.asked("nodes")) == 2


def test_an_expired_page_starts_the_list_again_once(kubernetes):
    kubernetes.lists["nodes"] = [k.node(f"shop-{n}") for n in range(300)]
    first = kubernetes.respond(PATHS["nodes"], {"limit": "250"})
    kubernetes.fail("nodes", first, (410, ""), forever=False)
    found = read(kubernetes)
    assert outcome(found["nodes"]) == ("ok", None)
    assert found["nodes"]["total"] == 300
    asked = [query.get("continue") for query in kubernetes.asked("nodes")]
    assert asked == [None, "250", None, "250"]


def test_a_list_that_expires_twice_is_given_up(kubernetes):
    kubernetes.fail("nodes", (410, ""))
    assert outcome(read(kubernetes)["nodes"]) == ("error", "expired")
    assert len(kubernetes.asked("nodes")) == 2


def test_a_list_read_again_keeps_no_owner_of_the_first_time(kubernetes):
    kubernetes.lists["pods"] = [
        k.pod(metadata={"ownerReferences": k.owned_by("ReplicaSet", "checkout-9")})
    ]
    page = {"metadata": {"continue": "1"}, "items": [k.replicaset("checkout-9", "c")]}
    kubernetes.fail("replicasets", (200, page), (410, ""), forever=False)
    (pod,) = read(kubernetes)["pods"]["items"]
    assert pod["owner"] == {
        "kind": "ReplicaSet",
        "name": None,
        "uid": uid("shop/checkout-9"),
    }


def memory_after(reader):
    """What a read finds, and the bytes it leaves behind it on its own, with
    no help of the garbage collector."""
    reader.read(time.monotonic() + 30)
    gc.collect()
    gc.disable()
    kept = []
    try:
        # Python's own table of strings can grow by 2 MB during one of them.
        for _ in range(2):
            tracemalloc.start()
            found = reader.read(time.monotonic() + 30)
            kept.append(tracemalloc.get_traced_memory()[0])
            tracemalloc.stop()
    finally:
        tracemalloc.stop()
        gc.enable()
    return found, min(kept)


@pytest.mark.parametrize(
    "body",
    [
        '{"items": [], "x": "%s',
        '["%s"]',
        '{"items": [1, "%s"]}',
        '{"items": [], "metadata": {"continue": ["%s"]}}',
        '{"items": [{"metadata": {"name": "%s"}}]}',
    ],
)
def test_an_answer_of_no_use_does_not_stay_in_memory(kubernetes, body):
    size = 2 * 1024 * 1024
    kubernetes.fail("deployments", (200, body % ("x" * size)))
    found, kept = memory_after(reader_of(kubernetes))
    assert found["deployments"]["error"] == "bad_json"
    assert kept < size / 2


def test_an_owner_is_in_the_namespace_of_what_it_owns(kubernetes):
    owned = k.owned_by("ReplicaSet", "checkout-9")
    run = k.owned_by("CronJob", "nightly", "batch/v1")
    kubernetes.lists.update(
        replicasets=[k.replicaset("checkout-9", "checkout")],
        cronjobs=[k.cronjob()],
        pods=[
            k.pod(metadata={"ownerReferences": owned}),
            k.pod("other", metadata={"ownerReferences": owned, "namespace": "z"}),
        ],
        jobs=[
            k.finished_job(
                "other",
                ago(1),
                failed=True,
                metadata={"ownerReferences": run, "namespace": "z"},
            )
        ],
    )
    found = read(kubernetes)
    owners = {row["name"]: row["owner"]["name"] for row in found["pods"]["items"]}
    assert owners == {"checkout-1": "checkout", "other": None}
    assert found["cronjobs"]["items"][0]["last_run"] is None


def test_a_job_whose_cronjob_cannot_be_told_is_listed(kubernetes):
    (owner,) = k.owned_by("CronJob", "nightly", "batch/v1")
    owner["uid"] = "nightly"
    kubernetes.lists["jobs"] = [k.job(metadata={"ownerReferences": [owner]})]
    section = read(kubernetes)["jobs"]
    assert [row["name"] for row in section["items"]] == ["migrate"]


def test_pods_without_their_owners_are_unread(kubernetes):
    one_of_each(kubernetes)
    kubernetes.fail("replicasets", (403, ""))
    found = read(kubernetes)
    assert outcome(found["pods"]) == ("error", "owners_unread")
    assert found["pods"]["problems_complete"] is None
    assert outcome(found["cronjobs"]) == ("ok", None)
    # The mounts were read all the same.
    assert found["volumes"]["items"][0]["node"] == "shop-1"


def test_jobs_unread_cost_the_pods_and_the_cronjobs(kubernetes):
    one_of_each(kubernetes)
    kubernetes.fail("jobs", (429, ""))
    found = read(kubernetes)
    assert outcome(found["jobs"]) == ("error", "throttled")
    assert outcome(found["pods"]) == ("error", "owners_unread")
    assert outcome(found["cronjobs"]) == ("error", "owners_unread")


def test_unread_keeps_the_first_reason(kubernetes):
    one_of_each(kubernetes)
    kubernetes.fail("jobs", (429, ""))
    kubernetes.fail("cronjobs", (404, ""))
    kubernetes.fail("pods", (403, ""))
    found = read(kubernetes)
    assert outcome(found["cronjobs"]) == ("error", "not_found")
    assert outcome(found["pods"]) == ("error", "forbidden")
    assert kubernetes.asked("replicasets") == []
    volume = found["volumes"]["items"][0]
    assert (volume["node"], volume["usage_missing"]) == (None, "kubelet_unread")


def test_an_object_that_cannot_be_read_fails_its_list(kubernetes, lines):
    kubernetes.lists["nodes"] = [k.node(), {"metadata": {"name": PLANTED}}]
    assert outcome(read(kubernetes)["nodes"]) == ("error", "bad_json")
    assert PLANTED not in str(lines)


def test_a_defect_costs_its_section_and_says_where_never_what(
    kubernetes, lines, monkeypatch
):
    def broken(_item):
        raise ValueError(PLANTED)

    monkeypatch.setattr(reading.rows, "node", broken)
    one_of_each(kubernetes)
    found = read(kubernetes)
    assert outcome(found["nodes"]) == ("error", "bad_json")
    assert outcome(found["pods"]) == ("ok", None)
    ((level, line),) = lines
    assert level == "error"
    assert "ValueError at test_cluster_reading.py:" in line
    assert PLANTED not in line


def test_an_api_that_refuses_the_token(kubernetes):
    for path in (*PATHS.values(), KUBE_SYSTEM, VERSION_PATH):
        kubernetes.fail(path, (401, ""))
    found = read(kubernetes)
    assert found["cluster"]["api"] == {"status": "refused", "error": "forbidden"}
    assert (found["cluster"]["uid"], found["cluster"]["uid_error"]) == (
        None,
        "forbidden",
    )
    assert {outcome(found[name]) for name in SECTIONS} == {("error", "forbidden")}


def test_an_api_that_only_answers_5xx(kubernetes):
    for path in (*PATHS.values(), KUBE_SYSTEM, VERSION_PATH):
        kubernetes.fail(path, (503, ""))
    found = read(kubernetes)
    assert found["cluster"]["api"] == {"status": "unreachable", "error": "http_error"}
    assert {outcome(found[name]) for name in SECTIONS} == {("error", "http_error")}


def test_an_api_that_is_down(directory, monkeypatch):
    monkeypatch.setattr(reading, "_now", lambda: NOW)
    with KubernetesApi(directory) as kubernetes:
        pass
    found = read(kubernetes)
    assert found["cluster"] == {
        "uid": None,
        "uid_error": "unreachable",
        "git_version": None,
        "api_cert_not_after": None,
        "api": {"status": "unreachable", "error": "unreachable"},
    }
    assert {outcome(found[name]) for name in SECTIONS} == {("error", "unreachable")}


def test_a_namespace_without_a_uid(kubernetes):
    kubernetes.fail(KUBE_SYSTEM, (200, {"metadata": {"uid": "x"}}))
    cluster = read(kubernetes)["cluster"]
    assert (cluster["uid"], cluster["uid_error"]) == (None, "bad_json")


def test_a_read_ends_in_time_with_what_it_has(kubernetes, monkeypatch):
    """A slow list costs itself and those after it, never the push."""
    monkeypatch.setattr(reading, "_LAST_WORK", 0.2)
    release = threading.Event()
    kubernetes.fail("statefulsets", trickle(release))
    one_of_each(kubernetes)
    reader = reader_of(kubernetes)
    try:
        start = time.monotonic()
        found = read(kubernetes, reader, budget=2.5)
        assert time.monotonic() - start < 6
        assert outcome(found["deployments"]) == ("ok", None)
        for name in SECTIONS[2:]:
            assert outcome(found[name]) == ("error", "deadline")
    finally:
        release.set()


def test_no_call_is_made_behind_one_that_is_still_stuck(kubernetes):
    reader = reader_of(kubernetes)
    release = threading.Event()
    stuck = threading.Thread(target=release.wait, args=(20,), daemon=True)
    stuck.start()
    reader.left_behind = stuck
    found = read(kubernetes, reader)
    assert {outcome(found[name]) for name in SECTIONS} == {("error", "deadline")}
    assert kubernetes.requests == []
    release.set()
    stuck.join()
    assert outcome(read(kubernetes, reader)["nodes"]) == ("ok", None)


def test_a_call_left_behind_is_known_after_a_defect_too(kubernetes, monkeypatch):
    """Else the next read would make another call behind it."""
    stuck = object()

    def broken(self):
        self._api.abandoned = stuck
        raise RuntimeError

    monkeypatch.setattr(reading._Pass, "run", broken)
    reader = reader_of(kubernetes)
    assert reader.left_behind is None
    with pytest.raises(RuntimeError):
        read(kubernetes, reader)
    assert reader.left_behind is stuck


# Who owns a pod


def test_the_owner_is_the_workload_at_the_top(kubernetes):
    def pod(name, kind, owner, api_version):
        references = k.owned_by(kind, owner, api_version)
        return k.pod(name, metadata={"ownerReferences": references})

    kubernetes.lists.update(
        pods=[
            pod("a", "ReplicaSet", "gone", "apps/v1"),
            pod("b", "ReplicaSet", "alone", "apps/v1"),
            pod("c", "Job", "migrate", "batch/v1"),
            pod("d", "Job", "nightly-1", "batch/v1"),
            pod("e", "StatefulSet", "postgres", "apps/v1"),
        ],
        replicasets=[{"metadata": k.meta("alone")}, k.replicaset("other", "x")],
        jobs=[
            k.job(),
            k.job(
                "nightly-1",
                metadata={
                    "ownerReferences": k.owned_by("CronJob", "nightly", "batch/v1")
                },
            ),
        ],
    )
    found = read(kubernetes)
    owners = [
        (row["owner"]["kind"], row["owner"]["name"], row["owner"]["uid"])
        for row in found["pods"]["items"]
    ]
    assert owners == [
        ("ReplicaSet", None, uid("shop/gone")),
        ("ReplicaSet", "alone", uid("shop/alone")),
        ("Job", "migrate", uid("shop/migrate")),
        ("CronJob", "nightly", uid("shop/nightly")),
        ("StatefulSet", "postgres", uid("shop/postgres")),
    ]


def test_the_last_run_is_the_one_that_finished_last(kubernetes):
    owner = {
        "metadata": {"ownerReferences": k.owned_by("CronJob", "nightly", "batch/v1")}
    }
    kubernetes.lists.update(
        cronjobs=[k.cronjob(), k.cronjob("weekly")],
        jobs=[
            k.finished_job("nightly-2", ago(10), failed=True, **owner),
            k.finished_job("nightly-1", ago(70), **owner),
            # Still running: it says nothing yet.
            k.job("nightly-3", **owner),
        ],
    )
    found = read(kubernetes)
    nightly, weekly = found["cronjobs"]["items"]
    assert (nightly["last_run"]["name"], nightly["last_run"]["state"]) == (
        "nightly-2",
        "failed",
    )
    assert weekly["last_run"] is None
    assert found["jobs"]["items"] == []


# What is kept of a long list


@pytest.fixture
def small_caps(monkeypatch):
    monkeypatch.setattr(reading, "CAPS", dict.fromkeys(SECTIONS, 2))


def test_the_agents_own_node_then_the_oldest(kubernetes, small_caps):
    def node(name, day):
        at = day and f"2026-11-{day}T00:00:00Z"
        return k.node(name, metadata={"creationTimestamp": at})

    kubernetes.lists["nodes"] = [
        node("shop-5", None),
        node("shop-4", "12"),
        node("shop-3", "10"),
        node("shop-2", "11"),
        node("shop-1", "20"),
    ]
    section = read(kubernetes)["nodes"]
    assert (section["status"], section["total"]) == ("truncated", 5)
    assert names(section) == ["shop-1", "shop-3"]


def test_what_has_a_problem_is_kept_first(kubernetes, small_caps):
    evicted = {"status": {"phase": "Failed", "reason": "Evicted", "conditions": None}}
    recent = {"metadata": {"creationTimestamp": ago(30)}}
    healthy = [k.pod(f"ok-{n}") for n in range(4)]
    bad = [k.pod(f"bad-{n}", **evicted, **recent) for n in range(3)]
    failed = k.finished_job("failed", ago(600), failed=True)
    done = [k.finished_job(f"done-{n}", ago(n)) for n in range(3)]
    kubernetes.lists.update(pods=[*healthy, bad[0]], jobs=[*done, k.job(), failed])
    found = read(kubernetes)
    assert names(found["pods"]) == ["bad-0", "ok-0"]
    assert (found["pods"]["total"], found["pods"]["problems_complete"]) == (5, True)
    # Then what still runs, before what is over.
    assert names(found["jobs"]) == ["failed", "migrate"]
    assert found["jobs"]["problems_complete"] is True
    kubernetes.lists["pods"] = [*healthy, *bad]
    found = read(kubernetes)
    assert names(found["pods"]) == ["bad-0", "bad-1"]
    assert (found["pods"]["total"], found["pods"]["problems_complete"]) == (7, False)


def test_a_push_that_weighs_too_much_is_cut_as_the_contract_says(
    kubernetes, monkeypatch
):
    evicted = {"status": {"phase": "Failed", "reason": "Evicted", "conditions": None}}
    recent = {"metadata": {"creationTimestamp": ago(30)}}
    one_of_each(kubernetes)
    kubernetes.lists["pods"] += [
        k.pod(f"bad-{n}", **evicted, **recent) for n in range(3)
    ]
    kubernetes.lists["jobs"].append(k.finished_job("failed", ago(5), failed=True))
    weight = len(json.dumps(read(kubernetes)))
    complete = []
    for limit in range(weight, 1500, -700):
        monkeypatch.setattr(reading, "fit", lambda found: fit(found, limit))
        found = read(kubernetes)
        assert names(found["nodes"]) == ["shop-1"]
        complete.append(found["pods"]["problems_complete"])
    # Whole, then without healthy rows, then without all its problems.
    assert complete == sorted(complete, reverse=True)
    assert (complete[0], complete[2], complete[-1]) == (True, True, False)


# Loops


def test_a_loop_begins_once(kubernetes):
    def looping(at):
        return k.pod(
            status={
                "conditions": k.unready(at),
                "containerStatuses": [
                    k.status_of(
                        ready=False,
                        restarts=3,
                        state=k.waiting("CrashLoopBackOff"),
                        last=k.ended(at),
                    )
                ],
            }
        )

    reader = reader_of(kubernetes)

    def since():
        problem = read(kubernetes, reader)["pods"]["items"][0]["problem"]
        return problem and problem["since"]

    kubernetes.lists["pods"] = [looping(ago(30))]
    assert since() == ago(30)
    kubernetes.lists["pods"] = [looping(ago(1))]
    assert since() == ago(30)
    # A read that failed forgets nothing.
    kubernetes.fail("pods", (500, ""))
    assert outcome(read(kubernetes, reader)["pods"]) == ("error", "http_error")
    del kubernetes.answers[PATHS["pods"]]
    assert since() == ago(30)
    kubernetes.lists["pods"] = [k.pod()]
    assert since() is None
    kubernetes.lists["pods"] = [looping(ago(1))]
    assert since() == ago(1)


def test_a_loop_seen_while_its_container_runs_is_the_same(kubernetes):
    """Without a readiness probe the pod is ready until the next crash."""

    def crashing(at, ready):
        return k.pod(
            status={
                "conditions": [k.condition("Ready")] if ready else k.unready(at),
                "containerStatuses": [
                    k.status_of(
                        ready=ready,
                        restarts=9,
                        state=None if ready else k.waiting("CrashLoopBackOff"),
                        last=k.ended(at),
                    )
                ],
            }
        )

    reader = reader_of(kubernetes)
    found = []
    for at, ready in (
        (ago(30), False),
        (ago(1), True),
        (ago(1), False),
        # Up for long enough: the next one is another loop.
        (ago(11), True),
        (ago(1), False),
    ):
        kubernetes.lists["pods"] = [crashing(at, ready)]
        problem = read(kubernetes, reader)["pods"]["items"][0]["problem"]
        found.append(problem and problem["since"])
    assert found == [ago(30), None, ago(30), None, ago(1)]


def test_a_list_read_again_keeps_no_loop_of_the_first_time(kubernetes, monkeypatch):
    clock = [NOW]
    monkeypatch.setattr(reading, "_now", lambda: clock[0])

    def crashed(at, ready):
        state = None if ready else k.waiting("CrashLoopBackOff")
        last = k.status_of(ready=ready, restarts=9, state=state, last=k.ended(at))
        conditions = [k.condition("Ready")] if ready else k.unready(at)
        return k.pod(status={"conditions": conditions, "containerStatuses": [last]})

    def since(*listed):
        kubernetes.lists["pods"] = list(listed)
        problem = read(kubernetes, reader)["pods"]["items"][0]["problem"]
        return problem and problem["since"]

    def expired(handler):
        clock[0] += 5
        handler.send_response(410)
        handler.send_header("Content-Length", "0")
        handler.end_headers()

    reader = reader_of(kubernetes)
    assert since(crashed(ago(30), False)) == ago(30)
    # Within ten minutes of the last crash, then no longer.
    healthy = crashed(ago(seconds=598), True)
    page = {"metadata": {"continue": "1"}, "items": [healthy]}
    kubernetes.fail("pods", (200, page), expired, forever=False)
    assert since(healthy) is None
    assert since(crashed(ago(1), False)) == ago(1)


def test_a_clock_that_was_late_once_leaves_no_date_behind(kubernetes, monkeypatch):
    """A pod made at 10:00:01 and crashed at 10:00:03, read at 10:00:00."""
    clock = [NOW]
    monkeypatch.setattr(reading, "_now", lambda: clock[0])
    kubernetes.lists["pods"] = [
        k.pod(
            metadata={"creationTimestamp": ago(seconds=-1)},
            status={
                "conditions": k.unready(ago(seconds=-3)),
                "containerStatuses": [
                    k.status_of(ready=False, state=k.waiting("CrashLoopBackOff"))
                ],
            },
        )
    ]

    def since(reader):
        return read(kubernetes, reader)["pods"]["items"][0]["problem"]["since"]

    reader = reader_of(kubernetes)
    assert since(reader) == ago(seconds=-1)
    clock[0] += 60
    assert since(reader) == ago(seconds=-3)
    # The agent starts again, and then goes on.
    reader = reader_of(kubernetes)
    assert since(reader) == ago(seconds=-3)
    clock[0] += 60
    assert since(reader) == ago(seconds=-3)
    # And one that starts while its clock is late.
    clock[0] = NOW
    reader = reader_of(kubernetes)
    assert since(reader) == ago(seconds=-1)
    clock[0] += 60
    assert since(reader) == ago(seconds=-3)


@pytest.mark.parametrize("waits", ["CrashLoopBackOff", "ImagePullBackOff"])
def test_no_problem_begins_after_its_section_was_read(kubernetes, monkeypatch, waits):
    """The clock of its node is 3 seconds ahead, and the owners take longer."""
    clock = [NOW]
    monkeypatch.setattr(reading, "_now", lambda: clock[0])
    state = k.status_of(ready=False, restarts=9, state=k.waiting(waits))
    status = {"conditions": k.unready(ago(seconds=-3)), "containerStatuses": [state]}
    owner = {"ownerReferences": k.owned_by("ReplicaSet", "checkout-7d9")}
    kubernetes.lists["pods"] = [k.pod(metadata=owner, status=status)]
    kubernetes.lists["replicasets"] = [k.replicaset("checkout-7d9", "checkout")]
    answered = kubernetes.respond

    def slow(path, query):
        if path in (reading.PATHS["replicasets"], reading.PATHS["jobs"]):
            clock[0] += 5
        return answered(path, query)

    monkeypatch.setattr(kubernetes, "respond", slow)
    reader = reader_of(kubernetes)
    found = read(kubernetes, reader)
    section, (row,) = found["pods"], found["pods"]["items"]
    assert found["jobs"]["read_at"] == ago(seconds=-10)
    assert row["owner"]["name"] == "checkout"
    assert row["problem"]["since"] == section["read_at"] == ago(0)
    # As its node dates it, once the clock is there.
    row = read(kubernetes, reader)["pods"]["items"][0]
    assert row["problem"]["since"] == ago(seconds=-3)


# Warnings


def test_warnings_are_one_row_per_object_and_reason(kubernetes):
    pull = 'Failed to pull image "registry.example.com/shop/app:9": not found'
    kubernetes.lists["warnings"] = [
        k.event("Failed", pull, number=1, lastTimestamp=ago(9)),
        k.event("Failed", "Error: " + PLANTED, number=2, lastTimestamp=ago(20)),
        k.event("BackOff", PLANTED, number=3),
        k.event("BackOff", PLANTED, about="checkout-2", number=4),
        k.event("Pulled", PLANTED, number=5, type="Normal"),
    ]
    found = [
        (row["name"], row["reason"], row["count"], row["last_at"], row["message"])
        for row in read(kubernetes)["warnings"]["items"]
    ]
    assert found == [
        ("checkout-1", "BackOff", 2, ago(3), None),
        ("checkout-2", "BackOff", 2, ago(3), None),
        ("checkout-1", "Failed", 4, ago(9), pull),
    ]


def test_the_newest_of_two_events_in_one_second_gives_the_text(kubernetes):
    kubernetes.lists["warnings"] = [
        k.event("FailedScheduling", text, number=n, lastTimestamp=None, eventTime=at)
        for n, (text, at) in enumerate(
            {
                "new": "2026-12-23T10:00:00.900000Z",
                "old": "2026-12-23T10:00:00.1Z",
            }.items()
        )
    ]
    (row,) = read(kubernetes)["warnings"]["items"]
    assert (row["message"], row["last_at"]) == ("new", "2026-12-23T10:00:00Z")


def test_a_failed_mount_says_so_without_its_arguments(kubernetes):
    text = (
        'MountVolume.SetUp failed for volume "media" : mount failed: exit status 32\n'
        f"Mounting command: mount\nMounting arguments: -o password={PLANTED} /mnt\n"
        "Output: mount error(13): Permission denied\n"
    )
    kubernetes.lists["warnings"] = [k.event("FailedMount", text)]
    (row,) = read(kubernetes)["warnings"]["items"]
    assert row["message"].endswith(
        "exit status 32 Output: mount error(13): Permission denied"
    )


def test_the_newest_warnings_are_kept_and_the_others_lose_their_text(
    kubernetes, small_caps, monkeypatch
):
    monkeypatch.setattr(reading, "_TEXTS_KEPT", 2)
    monkeypatch.setattr(reading, "PAGE_LIMIT", 6)
    kubernetes.lists["warnings"] = [
        k.event("FailedMount", f"text {n}", about=f"pod-{n}", lastTimestamp=ago(9 - n))
        for n in range(6)
    ]
    section = read(kubernetes)["warnings"]
    assert (section["status"], section["total"]) == ("truncated", 6)
    assert [(row["name"], row["message"]) for row in section["items"]] == [
        ("pod-5", "text 5"),
        ("pod-4", "text 4"),
    ]


def test_a_read_that_found_no_thread_says_so(kubernetes, monkeypatch):
    def start(_thread):
        raise RuntimeError("can't start new thread")

    reader = reader_of(kubernetes)
    with monkeypatch.context() as patched:
        patched.setattr(threading.Thread, "start", start)
        assert read(kubernetes, reader)["cluster"]["api"]["status"] == "unreachable"
    assert reader.no_thread is True
    read(kubernetes, reader)
    assert reader.no_thread is False


def test_the_texts_of_the_warnings_end_with_the_time_of_the_read(
    kubernetes, monkeypatch
):
    """No call looks at the clock there, and a text can be long to go through."""
    late = []

    def slow(event):
        late.append(event)
        return made(event)

    made = reading.rows.warning_row
    monkeypatch.setattr(reading.rows, "warning_row", slow)
    left = reading.ApiClient.left
    monkeypatch.setattr(
        reading.ApiClient, "left", lambda api: left(api) if len(late) < 3 else -0.6
    )
    kubernetes.lists["warnings"] = [
        k.event("FailedMount", "no", about=f"pod-{n}") for n in range(9)
    ]
    found = read(kubernetes)
    assert outcome(found["warnings"]) == ("error", "deadline")
    assert len(late) == 3
    assert outcome(found["pods"]) == ("ok", None)


def test_the_texts_of_the_warnings_that_are_not_sent_leave_the_memory(
    kubernetes, small_caps, monkeypatch
):
    """An event's text is let go once newer ones take its place."""

    class Text(str):
        pass

    alive = weakref.WeakSet()
    most = []

    def warning(item):
        most.append(len(alive))
        key, at, count, text = made(item)
        text = Text(text)
        alive.add(text)
        return key, at, count, text

    made = reading.rows.warning
    monkeypatch.setattr(reading.rows, "warning", warning)
    monkeypatch.setattr(reading, "_TEXTS_KEPT", 2)
    monkeypatch.setattr(reading, "PAGE_LIMIT", 6)
    kubernetes.lists["warnings"] = [
        k.event("FailedMount", f"text {n}", about=f"pod-{n}") for n in range(60)
    ]
    assert read(kubernetes)["warnings"]["total"] == 60
    # Twice what is kept, and one page.
    assert max(most) <= 2 * 2 + 6


def test_dates_are_the_clocks():
    assert abs(reading._now() - time.time()) < 5
