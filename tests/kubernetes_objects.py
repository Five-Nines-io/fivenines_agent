"""Objects as a Kubernetes API server answers them, with invented names.

Each holds PLANTED wherever a customer's secret can sit: an environment
variable, an argument, an annotation, a label, a termination message. It must
never come out of the Kubernetes agent.
"""

import copy

from fivenines_agent.cluster.values import moment
from tests.kubernetes_api import uid

PLANTED = "planted-value-7f3a"

# What the tests call now.
NOW = 1798020000  # 2026-12-23T10:00:00Z


def moment_in(seconds):
    return moment(NOW + seconds)


def ago(minutes=0, seconds=0):
    return moment_in(-minutes * 60 - seconds)


def merged(base, changes):
    """`base` with `changes`, object by object; a None takes the key out."""
    result = copy.deepcopy(base)
    for key, value in changes.items():
        if value is None:
            result.pop(key, None)
        elif isinstance(value, dict) and isinstance(result.get(key), dict):
            result[key] = merged(result[key], value)
        else:
            result[key] = copy.deepcopy(value)
    return result


def meta(name, namespace="shop", **more):
    base = {
        "name": name,
        "uid": uid(f"{namespace}/{name}"),
        "creationTimestamp": "2026-12-19T14:20:55Z",
        "generation": 1,
        "labels": {"app": PLANTED},
        "annotations": {"note": PLANTED},
        "managedFields": [{"manager": PLANTED}],
    }
    if namespace:
        base["namespace"] = namespace
    return merged(base, more)


def owned_by(kind, name, api_version="apps/v1", namespace="shop"):
    return [
        {
            "apiVersion": api_version,
            "kind": kind,
            "name": name,
            "uid": uid(f"{namespace}/{name}"),
            "controller": True,
            "blockOwnerDeletion": True,
        }
    ]


def container(name="app", **more):
    return merged(
        {
            "name": name,
            "image": f"registry.example.com/shop/{name}:1.4.2",
            "command": ["/bin/app", PLANTED],
            "args": [f"--password={PLANTED}"],
            "env": [{"name": "PASSWORD", "value": PLANTED}],
            "resources": {
                "requests": {"cpu": "100m", "memory": "128Mi"},
                "limits": {"cpu": "250m", "memory": "256Mi"},
            },
        },
        more,
    )


def template(*containers):
    return {
        "metadata": {"labels": {"app": PLANTED}, "annotations": {"note": PLANTED}},
        "spec": {"containers": list(containers) or [container()]},
    }


def status_of(name="app", ready=True, restarts=0, state=None, last=None):
    return {
        "name": name,
        "ready": ready,
        "restartCount": restarts,
        "image": "registry.example.com/shop/app:1.4.2",
        "state": state or {"running": {"startedAt": "2026-12-19T14:20:58Z"}},
        "lastState": last or {},
    }


def waiting(reason, message=None):
    state = {"reason": reason}
    if message is not None:
        state["message"] = message
    return {"waiting": state}


def ended(at, reason="Error", code=1):
    return {
        "terminated": {
            "reason": reason,
            "exitCode": code,
            "finishedAt": at,
            "message": PLANTED,
        }
    }


def condition(kind, status="True", at="2026-12-19T14:21:00Z", **more):
    return {"type": kind, "status": status, "lastTransitionTime": at, **more}


def unready(at, reason="ContainersNotReady"):
    more = {"reason": reason, "message": PLANTED} if reason else {}
    return [condition("PodScheduled"), condition("Ready", "False", at, **more)]


def mounting(claim):
    """The spec of a pod whose container mounts `claim`."""
    mount = {"name": "data", "mountPath": f"/{PLANTED}"}
    return {
        "volumes": [{"name": "data", "persistentVolumeClaim": {"claimName": claim}}],
        "containers": [{**container(), "volumeMounts": [mount]}],
    }


def pod(name="checkout-1", **changes):
    return merged(
        {
            "metadata": meta(name),
            "spec": {"nodeName": "shop-1", "containers": [container()]},
            "status": {
                "phase": "Running",
                "conditions": [condition("PodScheduled"), condition("Ready")],
                "containerStatuses": [status_of()],
            },
        },
        changes,
    )


def node(name="shop-1", **changes):
    return merged(
        {
            "metadata": meta(
                name,
                None,
                labels={
                    "node-role.kubernetes.io/control-plane": "true",
                    "node-role.kubernetes.io/etcd": "",
                    "node-role.kubernetes.io/example": "",
                },
            ),
            "spec": {"providerID": f"k3s://{PLANTED}", "podCIDR": "198.51.100.0/24"},
            "status": {
                "addresses": [
                    {"type": "Hostname", "address": name},
                    {"type": "InternalIP", "address": "nowhere"},
                    {"type": "InternalIP", "address": "192.0.2.11"},
                    {"type": "InternalIP", "address": "192.0.2.12"},
                ],
                "capacity": {"cpu": "4", "memory": "8127468Ki", "pods": "110"},
                "allocatable": {"cpu": "3800m", "memory": "8Gi", "pods": "110"},
                "conditions": [
                    condition("MemoryPressure", "False"),
                    condition("DiskPressure", "False"),
                    condition("PIDPressure", "False"),
                    condition("Ready", "True", reason="KubeletReady"),
                ],
                "nodeInfo": {
                    "machineID": "0123456789abcdef0123456789abcdef",
                    "bootID": "89abcdef-0123-4567-89ab-cdef01234567",
                    "kernelVersion": "6.8.0-79-generic",
                    "osImage": "Ubuntu 24.04.3 LTS",
                    "containerRuntimeVersion": "containerd://2.2.1-k3s1",
                    "kubeletVersion": "v1.37.4+k3s1",
                    "operatingSystem": "linux",
                    "architecture": "amd64",
                },
            },
        },
        changes,
    )


def dead_node(name="shop-2"):
    """The control plane lost its kubelet: every condition turns Unknown."""
    return node(
        name,
        status={
            "conditions": [
                condition(kind, "Unknown", ago(13), reason="NodeStatusUnknown")
                for kind in ("MemoryPressure", "DiskPressure", "PIDPressure", "Ready")
            ]
        },
    )


def deployment(name="checkout", **changes):
    return merged(
        {
            "metadata": meta(name),
            "spec": {"replicas": 2, "template": template()},
            "status": {
                "observedGeneration": 1,
                "replicas": 2,
                "updatedReplicas": 2,
                "readyReplicas": 2,
                "availableReplicas": 2,
                "conditions": [
                    condition("Available"),
                    condition("Progressing", reason="NewReplicaSetAvailable"),
                ],
            },
        },
        changes,
    )


def statefulset(name="postgres", **changes):
    return merged(
        {
            "metadata": meta(name),
            "spec": {
                "replicas": 3,
                "template": template(container("postgres")),
                "updateStrategy": {
                    "type": "RollingUpdate",
                    "rollingUpdate": {"partition": 0},
                },
            },
            "status": {
                "observedGeneration": 1,
                "replicas": 3,
                "readyReplicas": 3,
                "availableReplicas": 3,
                "updatedReplicas": 3,
            },
        },
        changes,
    )


def daemonset(name="node-agent", **changes):
    return merged(
        {
            "metadata": meta(name),
            "spec": {
                "template": template(container("node-agent")),
                "updateStrategy": {"type": "RollingUpdate"},
            },
            "status": {
                "observedGeneration": 1,
                "currentNumberScheduled": 3,
                "desiredNumberScheduled": 3,
                "numberMisscheduled": 0,
                "numberReady": 3,
                "numberAvailable": 3,
                "updatedNumberScheduled": 3,
            },
        },
        changes,
    )


def replicaset(name, owner):
    """As metadata only: what the agent asks for."""
    return {"metadata": meta(name, ownerReferences=owned_by("Deployment", owner))}


def job(name="migrate", **changes):
    return merged(
        {
            "metadata": meta(name),
            "spec": {"template": template(container("migrate"))},
            "status": {"active": 1, "startTime": ago(5)},
        },
        changes,
    )


def finished_job(name, at, failed=False, **changes):
    if failed:
        status = {
            "active": None,
            "failed": 1,
            "conditions": [
                condition("FailureTarget", "True", at, reason="BackoffLimitExceeded"),
                condition(
                    "Failed", "True", at, reason="BackoffLimitExceeded", message=PLANTED
                ),
            ],
        }
    else:
        status = {
            "active": None,
            "succeeded": 1,
            "completionTime": at,
            "conditions": [
                condition("Complete", "True", at, reason="CompletionsReached")
            ],
        }
    return merged(job(name, status=status), changes)


def cronjob(name="nightly", **changes):
    return merged(
        {
            "metadata": meta(name),
            "spec": {
                "schedule": "15 3 * * *",
                "suspend": False,
                "jobTemplate": {"spec": {"template": template(container("backup"))}},
            },
            "status": {
                "lastScheduleTime": "2026-12-23T03:15:00Z",
                "lastSuccessfulTime": "2026-12-23T03:16:42Z",
            },
        },
        changes,
    )


def claim(name="data-postgres-0", **changes):
    return merged(
        {
            "metadata": meta(name),
            "spec": {
                "storageClassName": "local-path",
                "resources": {"requests": {"storage": "20Gi"}},
                "volumeName": PLANTED,
            },
            "status": {"phase": "Bound", "capacity": {"storage": "20Gi"}},
        },
        changes,
    )


def event(reason, message, about="checkout-1", number=1, **changes):
    return merged(
        {
            "metadata": meta(f"{about}.{number}"),
            "type": "Warning",
            "reason": reason,
            "message": message,
            "involvedObject": {
                "kind": "Pod",
                "namespace": "shop",
                "name": about,
                "uid": uid(about),
                "fieldPath": PLANTED,
            },
            "count": 2,
            "lastTimestamp": ago(3),
        },
        changes,
    )


# What a kubelet answers


def used(millis, memory):
    """The figures of a node or a container."""
    return {
        "cpu": {"usageNanoCores": millis * 10**6, "usageCoreNanoSeconds": 7},
        "memory": {"workingSetBytes": memory, "usageBytes": 2 * memory},
    }


def disk(used_bytes, capacity):
    return {"usedBytes": used_bytes, "capacityBytes": capacity, "availableBytes": 1}


def pod_stats(name, *containers, claims=(), namespace="shop", **reference):
    """`claims`: (name of a claim, its disk()) each."""
    return {
        "podRef": {
            "name": name,
            "namespace": namespace,
            "uid": uid(f"{namespace}/{name}"),
        }
        | reference,
        "containers": [
            {"name": f"c{n}", **figures} for n, figures in enumerate(containers)
        ],
        # The pod's own figures hold what no container of it uses.
        **used(9999, 9999),
        "volume": [
            {
                "name": claim,
                "pvcRef": {"name": claim, "namespace": namespace},
                **figures,
            }
            for claim, figures in claims
        ]
        + [{"name": "settings", **disk(1, 2)}],
    }


def summary(*pods, **changes):
    return {
        "node": merged(
            {
                "nodeName": "shop-1",
                "systemContainers": [{"name": PLANTED}],
                **used(412, 3 * 2**30),
                "fs": disk(20 * 2**30, 80 * 2**30),
                "runtime": {
                    "imageFs": disk(5 * 2**30, 300 * 2**30),
                    "containerFs": disk(1, 200 * 2**30),
                },
            },
            changes,
        ),
        "pods": list(pods),
    }
