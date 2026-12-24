"""One builder per kind of row, but the pods' (contract, section 4).

A row is written field by field from what is read here; an object is never
copied, so what it also holds (variables, arguments, annotations, labels)
cannot follow. A field Kubernetes left out for being 0 or false is written so;
one that cannot be read is None.
"""

from fivenines_agent.cluster import values
from fivenines_agent.cluster.api import ReadError
from fivenines_agent.cluster.texts import has_text, image_name, warning_message
from fivenines_agent.cluster.values import obj, objects
from fivenines_agent.machine_identity import BOOT_PREFIX, MACHINE_PREFIX, digest_of

IMAGES_MAX = 5

_ROLE_LABEL = "node-role.kubernetes.io/"
_ROLES = ("control-plane", "etcd", "worker")

# What says that no machine stands behind a node: EKS Fargate's label, and the
# label and the taint virtual-kubelet gives its node by default.
_VIRTUAL_LABELS = {
    ("eks.amazonaws.com/compute-type", "fargate"),
    ("type", "virtual-kubelet"),
}
_VIRTUAL_TAINT = "virtual-kubelet.io/provider"


def identity(item, namespaced=True):
    """The keys that name a row. An object without them is no Kubernetes
    object: the answer cannot be read, so its section fails."""
    meta = obj(item.get("metadata"))
    keys = {"uid": values.uuid(meta.get("uid"))}
    if namespaced:
        keys["namespace"] = values.string(meta.get("namespace"))
    keys["name"] = values.string(meta.get("name"))
    if None in keys.values():
        raise ReadError("bad_json", "an object without a name or a uid")
    return keys


def created_at(item):
    return values.time(obj(item.get("metadata")).get("creationTimestamp"))


def controller(item):
    """The owner that manages `item`, as Kubernetes refers to it, or None."""
    for owner in objects(obj(item.get("metadata")).get("ownerReferences")):
        if owner.get("controller") is True:
            return owner
    return None


def owner(reference):
    """A pod's owner, from an owner reference; None without a kind or a uid."""
    kind, uid = values.string(reference.get("kind")), values.uuid(reference.get("uid"))
    if kind is None or uid is None:
        return None
    return {"kind": kind, "name": values.string(reference.get("name")), "uid": uid}


def is_kind(owner, group, kind):
    """Whether an owner reference names a `kind` of `group`: other groups have
    a Job of their own."""
    api_version = owner.get("apiVersion")
    return (
        owner.get("kind") == kind
        and isinstance(api_version, str)
        and api_version.startswith(f"{group}/")
    )


def conditions(item):
    """{type: condition} of an object's status."""
    found = objects(obj(item.get("status")).get("conditions"))
    return {c["type"]: c for c in found if isinstance(c.get("type"), str)}


def _images(template):
    """The images of a pod template's containers, each once."""
    containers = objects(obj(obj(template).get("spec")).get("containers"))
    images = [image_name(container.get("image")) for container in containers]
    return list(dict.fromkeys(image for image in images if image))[:IMAGES_MAX]


# Nodes


def _digests(info):
    """What tells a node apart without its raw ids; a key is absent when its
    id is not a valid one."""
    found = {}
    for key, name, prefix in (
        ("machine_digest", "machineID", MACHINE_PREFIX),
        ("boot_digest", "bootID", BOOT_PREFIX),
    ):
        raw = info.get(name)
        if isinstance(raw, str):
            digest = digest_of(raw.encode("ascii", errors="replace"), prefix)
            if digest is not None:
                found[key] = digest
    return found


def node(item):
    meta, spec, status = (obj(item.get(k)) for k in ("metadata", "spec", "status"))
    info = obj(status.get("nodeInfo"))
    labels = obj(meta.get("labels"))
    states = conditions(item)
    ready = obj(states.get("Ready"))
    return {
        **identity(item, namespaced=False),
        "created_at": created_at(item),
        "ready": {"True": "true", "False": "false"}.get(ready.get("status"), "unknown"),
        "ready_changed_at": values.time(ready.get("lastTransitionTime")),
        "ready_reason": values.string(ready.get("reason")),
        "pressure": {
            key: {"True": True, "False": False}.get(obj(states.get(name)).get("status"))
            for key, name in (
                ("memory", "MemoryPressure"),
                ("disk", "DiskPressure"),
                ("pid", "PIDPressure"),
            )
        },
        "unschedulable": values.flag(spec.get("unschedulable")),
        "roles": [role for role in _ROLES if _ROLE_LABEL + role in labels],
        "kubelet_version": values.string(info.get("kubeletVersion")),
        "os_image": values.string(info.get("osImage")),
        "kernel_version": values.string(info.get("kernelVersion")),
        "container_runtime": values.string(info.get("containerRuntimeVersion")),
        "arch": values.string(info.get("architecture")),
        "os": values.string(info.get("operatingSystem")),
        "provider": _provider(spec.get("providerID")),
        "internal_ip": _internal_ip(status.get("addresses")),
        **_digests(info),
        "virtual": _is_virtual(labels, spec),
        "capacity": _node_resources(status.get("capacity")),
        "allocatable": _node_resources(status.get("allocatable")),
        "kubelet_cert_not_after": None,
        # Until usage.py fills it.
        "usage": {
            "source": None,
            "error": "deadline",
            "cpu_millis": None,
            "memory_bytes": None,
            "disk_used_bytes": None,
            "disk_capacity_bytes": None,
            "image_disk_used_bytes": None,
            "image_disk_capacity_bytes": None,
        },
    }


def kubelet_endpoint(item):
    """(address, port) of a node's kubelet, either None when unknown."""
    status = obj(item.get("status"))
    endpoint = obj(obj(status.get("daemonEndpoints")).get("kubeletEndpoint"))
    port = values.count(endpoint.get("Port"))
    return _internal_ip(status.get("addresses")), (
        port if port and port < 2**16 else None
    )


def _provider(provider_id):
    """What stands before "://": the rest names the machine."""
    name, separator, _rest = str(provider_id or "").partition("://")
    if not separator or ":" in name or "/" in name:
        return None
    return values.string(name)


def _internal_ip(addresses):
    for address in objects(addresses):
        if address.get("type") == "InternalIP":
            found = values.ip(address.get("address"))
            if found:
                return found
    return None


def _is_virtual(labels, spec):
    return any(labels.get(key) == value for key, value in _VIRTUAL_LABELS) or any(
        taint.get("key") == _VIRTUAL_TAINT for taint in objects(spec.get("taints"))
    )


def _node_resources(amounts):
    amounts = obj(amounts)
    return {
        "cpu_millis": values.cpu_millis(amounts.get("cpu")),
        "memory_bytes": values.bytes_of(amounts.get("memory")),
        "pods": values.quantity_count(amounts.get("pods")),
    }


# Workloads


def _workload(item, desired, ready, available, updated, paused, rollout):
    spec, status = obj(item.get("spec")), obj(item.get("status"))
    generation = values.counter(obj(item.get("metadata")).get("generation"))
    observed = values.counter(status.get("observedGeneration"))
    settled = None if generation is None or observed is None else observed >= generation
    if settled is False:
        # The counters still are the former version's.
        rollout = _under_way(obj(spec.get("updateStrategy")))
    return {
        **identity(item),
        "created_at": created_at(item),
        "desired": desired,
        "ready": ready,
        "available": available,
        "updated": updated,
        "images": _images(spec.get("template")),
        "paused": paused,
        "rollout": rollout,
        "settled": settled,
    }


def _counters(item, *names):
    status = obj(item.get("status"))
    return [values.counter(status.get(name)) for name in names]


def deployment(item):
    spec = obj(item.get("spec"))
    desired = values.count(spec.get("replicas"))
    ready, available, updated, existing = _counters(
        item, "readyReplicas", "availableReplicas", "updatedReplicas", "replicas"
    )
    progress = obj(conditions(item).get("Progressing"))
    if progress.get("status") == "False":
        rollout = "stuck"
    elif None in (desired, available, updated, existing):
        rollout = None
    elif existing <= updated and (
        min(updated, available) >= desired
        # Once rolled out it stays so: a copy lost later is no rollout.
        or progress.get("reason") == "NewReplicaSetAvailable"
    ):
        rollout = "complete"
    else:
        rollout = "progressing"
    paused = values.flag(spec.get("paused"))
    return _workload(item, desired, ready, available, updated, paused, rollout)


def _under_way(strategy):
    """The rollout of a version that some copies do not run yet. With OnDelete
    a copy changes when a person deletes it: nothing progresses by itself."""
    return None if strategy.get("type") == "OnDelete" else "progressing"


def _rolled_out(updated, wanted, strategy):
    """The rollout of what has no condition for it."""
    if None in (updated, wanted):
        return None
    return "complete" if updated >= wanted else _under_way(strategy)


def statefulset(item):
    spec = obj(item.get("spec"))
    strategy = obj(spec.get("updateStrategy"))
    desired = values.count(spec.get("replicas"))
    ready, available, updated = _counters(
        item, "readyReplicas", "availableReplicas", "updatedReplicas"
    )
    partition = values.counter(obj(strategy.get("rollingUpdate")).get("partition"))
    rollout = _rolled_out(
        updated, None if None in (desired, partition) else desired - partition, strategy
    )
    status = obj(item.get("status"))
    revision = status.get("updateRevision")
    if revision and revision == status.get("currentRevision"):
        # No version is on its way: a copy lost since, on a dead node for one,
        # leaves the count above short.
        rollout = "complete"
    elif (
        rollout == "complete"
        and revision
        and status.get("currentRevision")
        and partition == 0
        and strategy.get("type") != "OnDelete"
        and (ready or 0) < desired
    ):
        # One is, until its copies are ready; the count takes them as they are.
        # With a partition or OnDelete the revisions differ for good, whatever
        # becomes of the copies: nothing to wait for.
        rollout = "progressing"
    return _workload(item, desired, ready, available, updated, False, rollout)


def daemonset(item):
    strategy = obj(obj(item.get("spec")).get("updateStrategy"))
    desired, ready, available, updated = _counters(
        item,
        "desiredNumberScheduled",
        "numberReady",
        "numberAvailable",
        "updatedNumberScheduled",
    )
    rollout = _rolled_out(updated, desired, strategy)
    return _workload(item, desired, ready, available, updated, False, rollout)


# Jobs


def job(item):
    spec, status = obj(item.get("spec")), obj(item.get("status"))
    holding = {
        name: condition
        for name, condition in conditions(item).items()
        if condition.get("status") == "True"
    }
    finished_at = None
    if "Complete" in holding:
        state, condition = "complete", holding["Complete"]
        finished_at = status.get("completionTime") or condition.get(
            "lastTransitionTime"
        )
    elif "Failed" in holding:
        # Declared failed: a failed Job has no completionTime.
        state, condition = "failed", holding["Failed"]
        finished_at = condition.get("lastTransitionTime")
    elif "Suspended" in holding or spec.get("suspend") is True:
        state, condition = "suspended", obj(holding.get("Suspended"))
    else:
        state, condition = "active", {}
    return {
        **identity(item),
        "images": _images(spec.get("template")),
        "state": state,
        "reason": values.string(condition.get("reason")),
        "started_at": values.time(status.get("startTime")),
        "finished_at": values.time(finished_at),
    }


def last_run(row):
    """cronjobs.last_run, from the row of a finished Job."""
    keys = ("name", "state", "reason", "started_at", "finished_at")
    return {key: row[key] for key in keys}


def cronjob(item, runs):
    """`runs`: {(namespace, uid) of a CronJob: its last_run}."""
    spec, status = obj(item.get("spec")), obj(item.get("status"))
    keys = identity(item)
    return {
        **keys,
        "images": _images(
            obj(obj(spec.get("jobTemplate")).get("spec")).get("template")
        ),
        "schedule": values.string(spec.get("schedule")),
        "time_zone": values.string(spec.get("timeZone")),
        "suspended": values.flag(spec.get("suspend")),
        "last_schedule_at": values.time(status.get("lastScheduleTime")),
        "last_success_at": values.time(status.get("lastSuccessfulTime")),
        "active": len(objects(status.get("active"))),
        "last_run": runs.get((keys["namespace"], keys["uid"])),
    }


# Volumes


def volume(item, mounts):
    """`mounts`: {(namespace, claim): its nodes} of the claims a pod mounts, or None
    when the pods could not be read."""
    spec, status = obj(item.get("spec")), obj(item.get("status"))
    keys = identity(item)
    claim = (keys["namespace"], keys["name"])
    phase = status.get("phase")
    asked = obj(obj(spec.get("resources")).get("requests"))
    return {
        **keys,
        "phase": phase if phase in ("Bound", "Lost") else "Pending",
        "storage_class": values.string(spec.get("storageClassName")),
        "requested_bytes": values.bytes_of(asked.get("storage")),
        "node": next(iter((mounts or {}).get(claim, ())), None),
        # Until usage.py fills it.
        "usage": None,
        "usage_missing": (
            "not_mounted"
            if mounts is not None and claim not in mounts
            else "kubelet_unread"
        ),
    }


# Warnings


def warning(item):
    """(key, when, how many times, raw text) of an event; None for one that
    is not a warning about an object."""
    about = obj(item.get("involvedObject"))
    kind, name = values.string(about.get("kind")), values.string(about.get("name"))
    reason = values.string(item.get("reason"))
    if item.get("type") == "Normal" or None in (kind, name, reason):
        return None
    series = obj(item.get("series"))
    times = (
        series.get("lastObservedTime"),
        item.get("lastTimestamp"),
        item.get("eventTime"),
    )
    at = next(filter(None, map(values.instant, times)), 0)
    times_seen = values.count(series.get("count")) or values.count(item.get("count"))
    text = item.get("message")
    return (
        (kind, values.string(about.get("namespace")), name, reason),
        at,
        # An event that says nothing happened once.
        times_seen or 1,
        text if has_text(reason, text) else None,
    )


def warning_row(event):
    (kind, namespace, name, reason), at, times_seen, text = event
    return {
        "kind": kind,
        "namespace": namespace,
        "name": name,
        "reason": reason,
        "message": warning_message(reason, text),
        "count": values.count(times_seen),
        "last_at": values.moment(int(at) or None),
    }
