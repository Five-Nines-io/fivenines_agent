"""Each kind of row of the Kubernetes contract, from Kubernetes' objects."""

import json

import pytest

from fivenines_agent.cluster import pods, rows
from fivenines_agent.cluster.api import ReadError
from tests import kubernetes_objects as k
from tests.kubernetes_api import uid
from tests.kubernetes_objects import NOW, PLANTED, ago, condition, merged
from tests.kubernetes_stub import VALIDATORS

ROWS = {
    "node": rows.node,
    "deployment": rows.deployment,
    "statefulset": rows.statefulset,
    "daemonset": rows.daemonset,
    "job": rows.job,
    "cronjob": lambda item: rows.cronjob(item, {}),
    "volume": lambda item: rows.volume(item, {}),
    "pod": lambda item: pods.pod(item, NOW, {}),
}


def checked(kind, row):
    """The row, once the schema's definition of its kind accepts it."""
    validator = VALIDATORS["push"].evolve(schema={"$ref": f"#/$defs/{kind}"})
    validator = validator.evolve(
        schema={"$defs": VALIDATORS["push"].schema["$defs"], **validator.schema}
    )
    assert [error.message for error in validator.iter_errors(row)] == []
    assert PLANTED not in json.dumps(row)
    return row


def made(kind, item):
    return checked(kind, ROWS[kind](item))


EMPTY = {
    "metadata": {"name": "a", "namespace": "b", "uid": uid("a")},
}


@pytest.mark.parametrize("kind", ROWS)
@pytest.mark.parametrize("noise", [None, 3, "x", [], [3], {"a": 1}], ids=repr)
def test_an_object_with_next_to_nothing_or_noise_still_makes_a_row(kind, noise):
    made(kind, EMPTY | {"spec": noise, "status": noise})


@pytest.mark.parametrize("kind", ROWS)
@pytest.mark.parametrize("key", ["name", "uid"])
def test_an_object_without_a_name_or_a_uid_is_unreadable(kind, key):
    with pytest.raises(ReadError) as raised:
        ROWS[kind]({"metadata": EMPTY["metadata"] | {key: None}})
    assert raised.value.error == "bad_json"


# Nodes


def test_node():
    row = made("node", k.node())
    assert row == {
        "uid": uid("None/shop-1"),
        "name": "shop-1",
        "created_at": "2026-12-19T14:20:55Z",
        "ready": "true",
        "ready_changed_at": "2026-12-19T14:21:00Z",
        "ready_reason": "KubeletReady",
        "pressure": {"memory": False, "disk": False, "pid": False},
        "unschedulable": False,
        "roles": ["control-plane", "etcd"],
        "kubelet_version": "v1.37.4+k3s1",
        "os_image": "Ubuntu 24.04.3 LTS",
        "kernel_version": "6.8.0-79-generic",
        # The contract's vectors, those of tests/test_machine_identity.py.
        "machine_digest": (
            "8808804715966feb1181de66c6299d51d0e4cb6bdeb5b4424810891cd694834f"
        ),
        "boot_digest": (
            "a15f9690ee4aa3c0b9f202e17a90e6b4e8f2d272faad37ea547eade989c664ba"
        ),
        "container_runtime": "containerd://2.2.1-k3s1",
        "arch": "amd64",
        "os": "linux",
        "provider": "k3s",
        "internal_ip": "192.0.2.11",
        "virtual": False,
        "capacity": {"cpu_millis": 4000, "memory_bytes": 8322527232, "pods": 110},
        "allocatable": {"cpu_millis": 3800, "memory_bytes": 8589934592, "pods": 110},
        "kubelet_cert_not_after": None,
        "usage": dict.fromkeys(row["usage"]) | {"error": "deadline"},
    }


@pytest.mark.parametrize(
    "raw", ["", "0" * 32, "ec2-0123456789", "\u00e9" * 32, "\ud800" * 32, 7, None]
)
def test_a_node_without_a_valid_id_has_no_digest_of_it(raw):
    row = made("node", k.node(status={"nodeInfo": {"machineID": raw}}))
    assert "machine_digest" not in row and "boot_digest" in row


def test_the_raw_ids_of_a_node_stay():
    sent = json.dumps(made("node", k.node())).replace("-", "")
    assert "0123456789abcdef0123456789abcdef" not in sent
    assert "89abcdef0123456789abcdef01234567" not in sent


def test_a_dead_node_is_unknown_and_so_are_its_pressures():
    row = made("node", k.dead_node())
    assert (row["ready"], row["ready_reason"]) == ("unknown", "NodeStatusUnknown")
    assert row["pressure"] == {"memory": None, "disk": None, "pid": None}


def test_a_node_under_pressure_not_ready_and_cordoned():
    conditions = [condition("DiskPressure"), condition("Ready", "False")]
    row = made(
        "node",
        k.node(spec={"unschedulable": True}, status={"conditions": conditions}),
    )
    assert (row["ready"], row["unschedulable"]) == ("false", True)
    assert row["pressure"] == {"memory": None, "disk": True, "pid": None}


@pytest.mark.parametrize(
    "provider_id, provider",
    [
        ("aws:///eu-west-3a/i-0abc", "aws"),
        ("k3s://shop-1", "k3s"),
        ("shop-1", None),
        ("a/b://c", None),
        ("://c", None),
        ("", None),
        (7, None),
    ],
)
def test_a_provider_is_a_word_and_never_the_machine(provider_id, provider):
    row = made("node", k.node(spec={"providerID": provider_id}))
    assert row["provider"] == provider


@pytest.mark.parametrize(
    "changes, virtual",
    [
        ({}, False),
        (
            {
                "metadata": {
                    "labels": {"eks.amazonaws.com/compute-type": "fargate"},
                }
            },
            True,
        ),
        ({"metadata": {"labels": {"eks.amazonaws.com/compute-type": "ec2"}}}, False),
        ({"metadata": {"labels": {"type": "virtual-kubelet"}}}, True),
        ({"spec": {"taints": [{"key": "virtual-kubelet.io/provider"}]}}, True),
        ({"spec": {"taints": [{"key": "node.kubernetes.io/unreachable"}]}}, False),
    ],
)
def test_a_node_without_a_machine(changes, virtual):
    assert made("node", k.node(**changes))["virtual"] is virtual


# Workloads


def test_deployment():
    assert made("deployment", k.deployment()) == {
        "uid": uid("shop/checkout"),
        "namespace": "shop",
        "name": "checkout",
        "created_at": "2026-12-19T14:20:55Z",
        "desired": 2,
        "ready": 2,
        "available": 2,
        "updated": 2,
        "images": ["registry.example.com/shop/app:1.4.2"],
        "paused": False,
        "rollout": "complete",
        "settled": True,
    }


def test_a_counter_kubernetes_left_out_is_0():
    """The Available condition still says True: it is not read."""
    lost = {"readyReplicas": None, "availableReplicas": None}
    row = made("deployment", k.deployment(status=lost))
    assert (row["ready"], row["available"]) == (0, 0)
    # Rolled out long ago: copies lost since are no rollout.
    assert row["rollout"] == "complete"


def progressing(status="True", reason="ReplicaSetUpdated"):
    return {"conditions": [condition("Progressing", status, reason=reason)]}


@pytest.mark.parametrize(
    "status, rollout",
    [
        (progressing(), "complete"),
        (progressing() | {"availableReplicas": 1}, "progressing"),
        (progressing() | {"updatedReplicas": 1}, "progressing"),
        (progressing() | {"replicas": 3}, "progressing"),
        (progressing("False", "ProgressDeadlineExceeded"), "stuck"),
        ({"updatedReplicas": -1}, None),
        # Rolled out, then scaled up or a copy lost.
        ({"replicas": 1, "updatedReplicas": 1, "availableReplicas": 1}, "complete"),
        # Rolled out, then changed.
        ({"replicas": 2, "updatedReplicas": 1}, "progressing"),
    ],
)
def test_the_rollout_of_a_deployment(status, rollout):
    assert made("deployment", k.deployment(status=status))["rollout"] == rollout


@pytest.mark.parametrize("kind", ["deployment", "statefulset", "daemonset"])
def test_a_change_the_controller_has_not_seen(kind):
    item = getattr(k, kind)(metadata={"generation": 2})
    row = made(kind, item)
    assert (row["settled"], row["rollout"]) == (False, "progressing")
    row = made(kind, merged(item, {"status": {"observedGeneration": "2"}}))
    assert (row["settled"], row["rollout"]) == (None, "complete")


def test_a_paused_deployment_scaled_to_0():
    item = k.deployment(spec={"replicas": 0, "paused": True}, status={"replicas": 0})
    row = made("deployment", item)
    assert (row["desired"], row["paused"]) == (0, True)


@pytest.mark.parametrize(
    "images",
    [
        ["reg.example/xapp-controller:1", "reg.example/xapp-monitoring:1"],
        ["reg.example/api:xapp-2026-12-23", "reg.example/api:xapp-2026-12-24"],
        [f"reg.example/api:npm_{commit * 5}" for commit in ("0a1b2c3d", "4e5f6a7b")],
        [
            f"reg.example/api:glpat-rotator-{commit * 5}"
            for commit in ("0a1b2c3d", "4e5f6a7b")
        ],
    ],
)
def test_two_images_that_begin_as_a_token_does_stay_two(images):
    containers = [k.container(image=image) for image in images]
    item = k.deployment(spec={"template": k.template(*containers)})
    assert made("deployment", item)["images"] == images


def test_images_are_listed_once_and_five_at_most():
    images = ["a:1", "a:1", "", "b", "c", "d", "e", "f"]
    containers = [k.container(image=image) for image in images]
    item = k.deployment(spec={"template": k.template(*containers)})
    assert made("deployment", item)["images"] == ["a:1", "b", "c", "d", "e"]


def test_an_image_loses_what_is_not_its_name():
    address = "https://registry.example.com/app:1"
    for image, left in (
        (f"{address}?sig={PLANTED}", address),
        (f"https://shop:{PLANTED}@registry.example.com/app:1", "[REDACTED]"),
    ):
        item = k.deployment(spec={"template": k.template(k.container(image=image))})
        assert made("deployment", item)["images"] == [left]


@pytest.mark.parametrize(
    "spec, updated, rollout",
    [
        ({}, 3, "complete"),
        ({}, 1, "progressing"),
        ({"updateStrategy": {"rollingUpdate": {"partition": 2}}}, 1, "complete"),
        ({"updateStrategy": {"type": "OnDelete"}}, 1, None),
        ({"updateStrategy": {"type": "OnDelete"}}, 3, "complete"),
        ({"replicas": None}, 3, None),
    ],
)
def test_the_rollout_of_a_statefulset(spec, updated, rollout):
    item = k.statefulset(spec=spec, status={"updatedReplicas": updated})
    row = made("statefulset", item)
    assert (row["rollout"], row["updated"], row["paused"]) == (rollout, updated, False)


def test_a_statefulset_without_a_version_on_its_way_is_rolled_out():
    """A copy on a dead node is not counted as updated, for good."""
    status = {"updatedReplicas": 2, "updateRevision": "a", "currentRevision": "a"}
    assert made("statefulset", k.statefulset(status=status))["rollout"] == "complete"
    status["updateRevision"] = "b"
    row = made("statefulset", k.statefulset(status=status))
    assert row["rollout"] == "progressing"


@pytest.mark.parametrize(
    "strategy, ready, rollout",
    [
        ({}, 2, "progressing"),
        ({}, 3, "complete"),
        # Kubernetes never makes these two revisions one.
        ({"type": "OnDelete"}, 2, "complete"),
        ({"rollingUpdate": {"partition": 1}}, 2, "complete"),
    ],
)
def test_a_statefulset_whose_last_copy_does_not_start(strategy, ready, rollout):
    revisions = {"updateRevision": "b", "currentRevision": "a"}
    item = k.statefulset(
        spec={"updateStrategy": strategy},
        status={"updatedReplicas": 3, "readyReplicas": ready, **revisions},
    )
    assert made("statefulset", item)["rollout"] == rollout


@pytest.mark.parametrize("kind", ["statefulset", "daemonset"])
@pytest.mark.parametrize(
    "strategy, rollout", [("RollingUpdate", "progressing"), ("OnDelete", None)]
)
def test_a_version_that_kubernetes_has_not_seen_yet(kind, strategy, rollout):
    """The counters are those of the version before it."""
    item = getattr(k, kind)(
        metadata={"generation": 2}, spec={"updateStrategy": {"type": strategy}}
    )
    row = made(kind, item)
    assert (row["settled"], row["rollout"]) == (False, rollout)


@pytest.mark.parametrize(
    "strategy, updated, rollout",
    [
        ("RollingUpdate", 3, "complete"),
        ("RollingUpdate", 1, "progressing"),
        ("OnDelete", 1, None),
    ],
)
def test_the_rollout_of_a_daemonset(strategy, updated, rollout):
    item = k.daemonset(
        spec={"updateStrategy": {"type": strategy}},
        status={"updatedNumberScheduled": updated, "numberReady": 2},
    )
    row = made("daemonset", item)
    assert (row["rollout"], row["desired"], row["ready"]) == (rollout, 3, 2)


# Jobs


def test_the_states_of_a_job():
    at = ago(1)
    suspended = k.job(
        spec={"suspend": True},
        status={"startTime": None, "conditions": None},
    )
    said = condition("Suspended", reason="JobSuspended")
    dated = k.finished_job("a", at, status={"completionTime": None})
    for item, expected in (
        (k.job(), ("active", None, ago(5), None)),
        (k.finished_job("a", at), ("complete", "CompletionsReached", ago(5), at)),
        (dated, ("complete", "CompletionsReached", ago(5), at)),
        (
            k.finished_job("a", at, failed=True),
            ("failed", "BackoffLimitExceeded", ago(5), at),
        ),
        (suspended, ("suspended", None, None, None)),
        (
            merged(suspended, {"status": {"conditions": [said]}}),
            ("suspended", "JobSuspended", None, None),
        ),
        (k.job(status={"conditions": [condition("Failed", "False")]}),)
        + (("active", None, ago(5), None),),
    ):
        row = made("job", item)
        assert (
            row["state"],
            row["reason"],
            row["started_at"],
            row["finished_at"],
        ) == expected


def test_cronjob():
    run = rows.last_run(rows.job(k.finished_job("nightly-1", ago(1), failed=True)))
    item = k.cronjob(spec={"timeZone": "Europe/Paris"}, status={"active": [{}, {}]})
    row = checked("cronjob", rows.cronjob(item, {("shop", uid("shop/nightly")): run}))
    assert row == {
        "uid": uid("shop/nightly"),
        "namespace": "shop",
        "name": "nightly",
        "images": ["registry.example.com/shop/backup:1.4.2"],
        "schedule": "15 3 * * *",
        "time_zone": "Europe/Paris",
        "suspended": False,
        "last_schedule_at": "2026-12-23T03:15:00Z",
        "last_success_at": "2026-12-23T03:16:42Z",
        "active": 2,
        "last_run": {
            "name": "nightly-1",
            "state": "failed",
            "reason": "BackoffLimitExceeded",
            "started_at": ago(5),
            "finished_at": ago(1),
        },
    }


# Volumes


def test_volume():
    mounts = {("shop", "data-postgres-0"): ("shop-3", "shop-1")}
    assert checked("volume", rows.volume(k.claim(), mounts)) == {
        "uid": uid("shop/data-postgres-0"),
        "namespace": "shop",
        "name": "data-postgres-0",
        "phase": "Bound",
        "storage_class": "local-path",
        "requested_bytes": 21474836480,
        "node": "shop-3",
        "usage": None,
        "usage_missing": "kubelet_unread",
    }


def test_a_volume_nobody_mounts_or_nobody_knows():
    for mounts, why in (({}, "not_mounted"), (None, "kubelet_unread")):
        row = checked("volume", rows.volume(k.claim(), mounts))
        assert (row["node"], row["usage_missing"]) == (None, why)


# Warnings


def test_the_date_and_count_of_a_warning():
    series = {"count": 9, "lastObservedTime": "2026-12-23T09:59:00.123456Z"}
    for changes, expected in (
        ({}, (ago(3), 2)),
        ({"series": series}, (ago(1), 9)),
        (
            {"count": None, "lastTimestamp": None, "eventTime": ago(2)},
            (ago(2), 1),
        ),
        ({"lastTimestamp": None}, (None, 2)),
    ):
        row = rows.warning_row(rows.warning(k.event("BackOff", PLANTED, **changes)))
        checked("warning", row)
        assert (row["last_at"], row["count"], row["message"]) == (*expected, None)


@pytest.mark.parametrize(
    "changes",
    [
        {"type": "Normal"},
        {"reason": None},
        {"involvedObject": {"kind": None}},
        {"involvedObject": {"name": None}},
    ],
    ids=repr,
)
def test_an_event_that_is_no_warning_about_an_object(changes):
    assert rows.warning(k.merged(k.event("BackOff", "x"), changes)) is None
