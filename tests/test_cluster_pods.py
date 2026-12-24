"""A pod's row, and what is wrong with it."""

import pytest

from fivenines_agent.cluster import pods
from tests import kubernetes_objects as k
from tests.kubernetes_api import uid
from tests.kubernetes_objects import (
    NOW,
    PLANTED,
    ago,
    condition,
    ended,
    owned_by,
    status_of,
    unready,
    waiting,
)
from tests.test_cluster_rows import checked


def row_of(item, loops=()):
    row = pods.pod(item, NOW, dict(loops))
    pods.hold(row, ago(0))
    if isinstance(row["owner"], pods.Via):
        row["owner"] = {**row["owner"]._asdict(), "name": None}
    return checked("pod", row)


def problem_of(**changes):
    return row_of(k.pod(**changes))["problem"]


def problem(code, container=None, reason=None, since=None, **more):
    empty = {"message": None, "exit_code": None, "memory_limit_bytes": None}
    return {
        "code": code,
        "container": container,
        "reason": reason,
        "since": since,
        **empty,
        **more,
    }


def test_a_healthy_pod():
    assert row_of(k.pod()) == {
        "uid": uid("shop/checkout-1"),
        "namespace": "shop",
        "name": "checkout-1",
        "node": "shop-1",
        "created_at": "2026-12-19T14:20:55Z",
        "deleting_since": None,
        "phase": "Running",
        "ready": True,
        "owner": None,
        "restarts": 0,
        "requests": {"cpu_millis": 100, "memory_bytes": 134217728},
        "limits": {"cpu_millis": 250, "memory_bytes": 268435456},
        "usage": None,
        "last_oom": None,
        "problem": None,
    }


def test_ready_is_the_condition():
    for conditions, ready in (
        ([], False),
        ([condition("Ready", "False")], False),
        ([condition("Ready", "Unknown")], None),
    ):
        row = row_of(k.pod(status={"conditions": conditions}))
        assert row["ready"] is ready


# Its owner


def owner_of(references):
    return pods.pod(k.pod(metadata={"ownerReferences": references}), NOW, {})["owner"]


def test_an_owner_that_has_an_owner_is_left_to_resolve():
    replicaset = owned_by("ReplicaSet", "checkout-7c9d8b6f5d")
    assert owner_of(replicaset) == ("ReplicaSet", uid("shop/checkout-7c9d8b6f5d"))
    job = owned_by("Job", "migrate", "batch/v1")
    assert owner_of(job) == pods.Via("Job", uid("shop/migrate"))


def test_any_other_owner_is_the_workload():
    for kind, api_version in (
        ("StatefulSet", "apps/v1"),
        ("Job", "batch.example.com/v1alpha1"),
        ("Database", "example.com/v1"),
    ):
        assert owner_of(owned_by(kind, "main", api_version)) == {
            "kind": kind,
            "name": "main",
            "uid": uid("shop/main"),
        }


def test_a_pod_nobody_owns():
    static = owned_by("Node", "shop-1", "v1")
    not_managing = [owned_by("ReplicaSet", "a")[0] | {"controller": False}]
    without_uid = [owned_by("Database", "a")[0] | {"uid": "a"}]
    without_kind = [owned_by("Database", "a")[0] | {"kind": None}]
    for references in (static, not_managing, without_uid, without_kind, None):
        assert owner_of(references) is None


# What it asks for


def resources_of(**spec):
    row = row_of(k.pod(spec=spec))
    return tuple(row["requests"].values()), tuple(row["limits"].values())


def test_resources_are_summed_over_what_runs_together():
    init = k.container("setup")
    sidecar = k.container("proxy", restartPolicy="Always")
    bare = k.container("bare", resources=None)
    both = {"containers": [k.container(), k.container("b")]}
    assert resources_of(**both, initContainers=[init, sidecar]) == (
        (300, 3 * 134217728),
        (750, 3 * 268435456),
    )
    # No request counts as 0; without a limit on one there is none.
    assert resources_of(containers=[k.container(), bare]) == (
        (100, 134217728),
        (None, None),
    )
    assert resources_of(containers=[bare]) == ((0, 0), (None, None))


def test_the_pods_own_resources_win():
    own = {"requests": {"cpu": "2"}, "limits": {"cpu": "3", "memory": "bad"}}
    assert resources_of(resources=own) == ((2000, 134217728), (3000, None))


def test_restarts_count_the_init_containers():
    statuses = {
        "initContainerStatuses": [status_of("setup", restarts=2)],
        "containerStatuses": [status_of(restarts=3), {"name": "b"}],
    }
    assert row_of(k.pod(status=statuses))["restarts"] == 5
    statuses = {"containerStatuses": [status_of(restarts=-1)]}
    assert row_of(k.pod(status=statuses))["restarts"] is None


# Which are listed


@pytest.mark.parametrize(
    "status, listed",
    [
        ({"phase": "Succeeded"}, False),
        ({"phase": "Running"}, True),
        ({}, True),
        ({"phase": "Failed", "conditions": unready(ago(60))}, True),
        ({"phase": "Failed", "conditions": unready(ago(24 * 60 + 1))}, False),
        (
            {
                "phase": "Failed",
                "conditions": unready(ago(24 * 60 + 1)),
                "containerStatuses": [status_of(state=ended(ago(60)))],
            },
            True,
        ),
        # Only its creation, four days ago, dates it.
        ({"phase": "Failed"}, False),
    ],
)
def test_a_pod_that_ended_is_not_listed_for_long(status, listed):
    assert pods.is_listed({"metadata": k.meta("a"), "status": status}, NOW) is listed


def test_a_failed_pod_nothing_dates_is_listed():
    assert pods.is_listed({"status": {"phase": "Failed"}}, NOW)


def test_the_claims_a_pod_mounts():
    volumes = [
        {"name": "data", "persistentVolumeClaim": {"claimName": "data-postgres-0"}},
        {"name": "cache", "ephemeral": {"volumeClaimTemplate": {}}},
        {"name": "settings", "configMap": {"name": "x"}},
    ]
    named = [{"name": volume["name"]} for volume in volumes]
    spec = {"volumes": volumes, "containers": [k.container(volumeMounts=named)]}
    assert pods.claims(k.pod(spec=spec)) == [
        ("data-postgres-0", "shop-1"),
        ("checkout-1-cache", "shop-1"),
    ]
    assert pods.claims(k.pod(spec={**spec, "nodeName": None})) == []
    assert pods.claims(k.pod(spec=spec, status={"phase": "Succeeded"})) == []


@pytest.mark.parametrize(
    "containers", ["containers", "initContainers", "ephemeralContainers"]
)
@pytest.mark.parametrize("places", ["volumeMounts", "volumeDevices"])
def test_a_claim_counts_when_a_container_names_its_volume(containers, places):
    """The kubelet does not mount one that none names."""
    volumes = k.mounting("data-0")["volumes"]
    assert pods.claims(k.pod(spec={"volumes": volumes})) == []
    using = k.container("other", **{places: [{"name": "data"}]})
    item = k.pod(spec={"volumes": volumes, containers: [using]})
    assert pods.claims(item) == [("data-0", "shop-1")]


@pytest.mark.parametrize(
    "state, mounted",
    [
        ({"waiting": {}}, False),
        (waiting("ContainerCreating"), False),
        (waiting("PodInitializing"), False),
        # Its volumes come before its image, and before its first container.
        (waiting("ErrImagePull"), True),
        ({"running": {"startedAt": ago(1)}}, True),
        (ended(ago(1)), True),
    ],
)
def test_a_pending_pod_may_still_wait_for_its_volume(state, mounted):
    containers = [status_of(ready=False, state=state)]
    item = k.pod(
        spec=k.mounting("data"),
        status={"phase": "Pending", "initContainerStatuses": containers},
    )
    item["status"]["containerStatuses"] = None
    assert pods.claims(item) == ([("data", "shop-1")] if mounted else [])


@pytest.mark.parametrize("ready, mounted", [("True", True), ("False", False)])
def test_a_pending_pod_that_pulls_its_image_has_its_volume(ready, mounted):
    creating = status_of(ready=False, state=waiting("ContainerCreating"))
    status = {
        "phase": "Pending",
        "conditions": [k.condition("PodReadyToStartContainers", ready)],
        "containerStatuses": [creating],
    }
    item = k.pod(spec=k.mounting("data"), status=status)
    assert pods.claims(item) == ([("data", "shop-1")] if mounted else [])


# What is wrong with it


def test_unplaced():
    conditions = [
        condition(
            "PodScheduled",
            "False",
            ago(2),
            reason="Unschedulable",
            message="0/1 nodes are available: 1 Insufficient memory.",
        )
    ]
    status = {"phase": "Pending", "conditions": conditions, "containerStatuses": None}
    row = row_of(k.pod(spec={"nodeName": None}, status=status))
    assert (row["node"], row["ready"], row["restarts"]) == (None, False, 0)
    assert row["problem"] == problem(
        "unplaced",
        reason="Unschedulable",
        since=ago(2),
        message="0/1 nodes are available: 1 Insufficient memory.",
    )


def stopped(state, at=None, **more):
    """The status of a pod whose container is in `state`."""
    return {
        "phase": "Pending",
        "conditions": unready(at or ago(2)),
        "containerStatuses": [status_of(ready=False, state=state, **more)],
    }


@pytest.mark.parametrize(
    "reason",
    [
        "ErrImagePull",
        "ImagePullBackOff",
        "InvalidImageName",
        "ErrImageNeverPull",
        "ImageInspectError",
        "RegistryUnavailable",
        "SignatureValidationFailed",
    ],
)
def test_image(reason):
    text = (
        f'failed: Head "https://registry.example.com/v2?a={PLANTED}": dial tcp: refused'
    )
    assert problem_of(status=stopped(waiting(reason, text))) == problem(
        "image",
        "app",
        reason,
        ago(2),
        message='failed: Head "https://registry.example.com/v2": dial tcp: refused',
    )


def test_config():
    missing = 'secret "shop-settings" not found'
    for reason, text, message in (
        ("CreateContainerConfigError", missing, missing),
        ("CreateContainerConfigError", f"failed: /data/{PLANTED}", None),
        # The container runtime's own words can quote the command line.
        ("CreateContainerError", missing, None),
    ):
        found = problem_of(status=stopped(waiting(reason, text)))
        assert found == problem("config", "app", reason, ago(2), message=message)


def test_the_first_that_applies_wins():
    status = stopped(waiting("CrashLoopBackOff"), last=ended(ago(1)), restarts=3)
    status["containerStatuses"].append(
        status_of("b", ready=False, state=waiting("ErrImagePull"))
    )
    found = problem_of(status=status)
    assert (found["code"], found["container"]) == ("image", "b")


def test_a_loop_reads_the_same_while_it_waits_and_while_it_runs():
    seen = []
    for state, last in (
        (waiting("CrashLoopBackOff", PLANTED), ended(ago(4))),
        ({"running": {}}, ended(ago(4))),
        (ended(ago(1)), ended(ago(4))),
    ):
        status = stopped(state, at=ago(30), last=last, restarts=4)
        seen.append(problem_of(status=status))
    expected = problem("crash_loop", "app", "Error", ago(30), exit_code=1)
    assert seen == [expected] * 3


def test_a_loop_keeps_the_date_it_began():
    """Without a readiness probe a container is ready at each start: the
    condition's date is that of the last crash."""
    item = k.pod(status=stopped(waiting("CrashLoopBackOff"), at=ago(1)))
    loops = {uid("shop/checkout-1"): ago(45)}
    assert row_of(item)["problem"]["since"] == ago(1)
    assert row_of(item, loops)["problem"]["since"] == ago(45)


def test_nothing_began_in_the_future():
    """The clock of a node can be ahead of this pod's."""
    item = k.pod(status=stopped(waiting("ImagePullBackOff"), at=ago(-3)))
    assert row_of(item)["problem"]["since"] == ago(0)


@pytest.mark.parametrize("created, since", [(-1, -1), (0, 0), (1, 0), (None, 0)])
def test_nothing_began_before_its_pod(created, since):
    """Made, by the API server's clock, after the time of the reading."""
    made = {"creationTimestamp": None if created is None else ago(seconds=created)}
    status = stopped(waiting("ImagePullBackOff"), at=ago(seconds=-3))
    found = problem_of(metadata=made, status=status)
    assert found["since"] == ago(seconds=since)


def test_a_problem_that_nothing_dates():
    status = stopped(waiting("ImagePullBackOff"), at="yesterday")
    found = problem_of(metadata={"creationTimestamp": None}, status=status)
    assert found["since"] is None


def test_a_loop_whose_last_end_is_not_known():
    found = problem_of(status=stopped(waiting("CrashLoopBackOff")))
    assert (found["reason"], found["exit_code"]) == ("CrashLoopBackOff", None)


def test_a_loop_for_lack_of_memory_says_the_limit():
    end = ended(ago(1), "OOMKilled", 137)
    status = stopped(waiting("CrashLoopBackOff"), last=end, restarts=2)
    found = problem_of(status=status)
    assert found == problem(
        "crash_loop",
        "app",
        "OOMKilled",
        ago(2),
        exit_code=137,
        memory_limit_bytes=268435456,
    )


@pytest.mark.parametrize(
    "restarts, last, state",
    [
        (0, ended(ago(1)), {"running": {}}),
        (1, ended(ago(10)), {"running": {}}),
        (1, None, {"running": {}}),
    ],
)
def test_a_restart_that_is_no_loop(restarts, last, state):
    assert problem_of(status=stopped(state, last=last, restarts=restarts)) is None


def test_a_ready_pod_that_restarted_is_no_loop():
    statuses = [status_of(restarts=1, last=ended(ago(1)))]
    assert problem_of(status={"containerStatuses": statuses}) is None


def test_the_loop_is_the_container_that_is_not_ready():
    status = stopped({"running": {}}, last=ended(ago(1)), restarts=1)
    ready = status_of("proxy", restarts=1, last=ended(ago(1)))
    status["containerStatuses"].insert(0, ready)
    assert problem_of(status=status)["container"] == "app"


def test_an_init_container_that_did_its_work_is_not_looked_at():
    done = status_of(
        "setup",
        restarts=1,
        state=ended(ago(1), "Completed", 0),
        last=ended(ago(2)),
    )
    status = stopped(waiting("PodInitializing")) | {"initContainerStatuses": [done]}
    spec = {"initContainers": [k.container("setup")]}
    assert problem_of(spec=spec, status=status) is None
    # The same in one that keeps running beside the others is a crash.
    spec = {"initContainers": [k.container("setup", restartPolicy="Always")]}
    assert problem_of(spec=spec, status=status)["container"] == "setup"


def test_oom():
    kill = ended(ago(22), "OOMKilled", 137)
    statuses = [status_of("proxy", last=ended(ago(5))), status_of(last=kill)]
    row = row_of(k.pod(status={"containerStatuses": statuses}))
    assert row["last_oom"] == {"container": "app", "finished_at": ago(22)}
    assert row["problem"] == problem(
        "oom",
        "app",
        "OOMKilled",
        ago(22),
        exit_code=137,
        memory_limit_bytes=268435456,
    )


def test_a_kill_in_a_container_that_ended_well_since_is_no_problem():
    kill = ended(ago(22), "OOMKilled", 137)
    done = status_of(
        "setup", restarts=1, state=ended(ago(21), "Completed", 0), last=kill
    )
    status = {"initContainerStatuses": [done]}
    row = row_of(k.pod(spec={"initContainers": [k.container("setup")]}, status=status))
    assert row["last_oom"] == {"container": "setup", "finished_at": ago(22)}
    assert row["problem"] is None
    # Of two, the one whose last end it was, though it is the older one.
    older = ended(ago(30), "OOMKilled", 137)
    status["containerStatuses"] = [status_of(last=older)]
    row = row_of(k.pod(spec={"initContainers": [k.container("setup")]}, status=status))
    assert row["last_oom"]["container"] == "setup"
    assert (row["problem"]["container"], row["problem"]["since"]) == ("app", ago(30))


def test_an_old_kill_is_remembered_and_no_problem():
    statuses = [status_of(last=ended(ago(60), "OOMKilled", 137))]
    row = row_of(k.pod(status={"containerStatuses": statuses}))
    assert (row["last_oom"]["finished_at"], row["problem"]) == (ago(60), None)


def test_a_kill_in_a_container_the_pod_no_longer_describes():
    statuses = [status_of("gone", last=ended(ago(1), "OOMKilled", 137))]
    found = problem_of(status={"containerStatuses": statuses})
    assert (found["container"], found["memory_limit_bytes"]) == ("gone", None)


def deleting(minutes, grace=30):
    """Asked for `minutes` ago."""
    return {
        "deletionTimestamp": k.moment_in(grace - minutes * 60),
        "deletionGracePeriodSeconds": grace,
    }


@pytest.mark.parametrize(
    "status", [{}, stopped(waiting("ImagePullBackOff"), at=ago(60))], ids=["ok", "bad"]
)
def test_a_pod_being_deleted_has_one_possible_problem(status):
    row = row_of(k.pod(metadata=deleting(10), status=status))
    assert (row["deleting_since"], row["problem"]) == (ago(10), None)
    row = row_of(k.pod(metadata=deleting(11), status=status))
    assert row["problem"] == problem("stuck_deleting", since=ago(11))


def test_a_deletion_without_a_grace_period():
    row = row_of(k.pod(metadata={"deletionTimestamp": ago(1)}))
    assert row["deleting_since"] == ago(1)


def test_not_ready():
    status = stopped({"running": {}}, at=ago(10))
    assert problem_of(status=status) == problem(
        "not_ready", "app", "ContainersNotReady", ago(10)
    )
    status = stopped({"running": {}}, at=ago(9, 59))
    assert problem_of(status=status) is None
    status = stopped(waiting("ContainerCreating"), at=ago(10))
    assert problem_of(status=status)["reason"] == "ContainerCreating"


def test_not_ready_on_a_dead_node():
    """The node controller turns the condition alone, without a reason."""
    conditions = [condition("PodScheduled"), condition("Ready", "False", ago(13))]
    found = problem_of(status={"conditions": conditions})
    assert found == problem("not_ready", since=ago(13))


def test_an_evicted_pod_says_so():
    status = {
        "phase": "Failed",
        "reason": "Evicted",
        "message": PLANTED,
        "conditions": [condition("DisruptionTarget", at=ago(12))],
        "containerStatuses": None,
    }
    created = {"creationTimestamp": ago(30)}
    row = row_of(k.pod(metadata=created, status=status))
    assert row["phase"] == "Failed"
    assert row["problem"] == problem("not_ready", reason="Evicted", since=ago(30))


def test_a_pod_nothing_dates_has_no_problem():
    status = {"conditions": None}
    assert problem_of(metadata={"creationTimestamp": None}, status=status) is None
