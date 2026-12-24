"""A pod's row, and what is wrong with it (contract, 4.4).

A container's termination message can hold the last lines of its log: it is
never read here, nor logged.
"""

from typing import NamedTuple

from fivenines_agent.cluster import values
from fivenines_agent.cluster.rows import (
    conditions,
    controller,
    created_at,
    identity,
    is_kind,
    owner,
)
from fivenines_agent.cluster.texts import config_message, message
from fivenines_agent.cluster.values import obj, objects

FAILED_LISTED = 24 * 3600
LOOP_WINDOW = 10 * 60
OOM_WINDOW = 3600
STUCK_AFTER = 10 * 60
NOT_READY_AFTER = 10 * 60

_IMAGE_REASONS = (
    "ErrImagePull",
    "ImagePullBackOff",
    "InvalidImageName",
    "ErrImageNeverPull",
    "ImageInspectError",
    "RegistryUnavailable",
    "SignatureValidationFailed",
)
_CONFIG_REASONS = ("CreateContainerConfigError", "CreateContainerError")


class Via(NamedTuple):
    """An owner that has an owner: a ReplicaSet or a Job, whose name and own
    controller are read after the pods."""

    kind: str
    uid: str


class _Container(NamedTuple):
    name: str | None
    ready: bool
    restarted: bool
    done: bool  # an init container that did its work
    waiting: dict
    ended: dict  # its last end, {} when it never ended


def is_listed(item, now):
    """Not a pod that succeeded, nor one that failed more than 24 h ago:
    evicted ones stay for weeks."""
    status = obj(item.get("status"))
    if status.get("phase") != "Failed":
        return status.get("phase") != "Succeeded"
    ends = [c.get("lastTransitionTime") for c in conditions(item).values()]
    ends += [end.get("finishedAt") for _name, end in _ends(status)]
    known = [at for at in map(values.seconds, ends) if at is not None]
    created = values.seconds(obj(item.get("metadata")).get("creationTimestamp"))
    ended = max(known, default=created)
    return ended is None or now - ended <= FAILED_LISTED


def claims(item):
    """The names of the claims a running pod mounts, and its node. A volume
    that none of its containers names is never mounted."""
    spec, status = obj(item.get("spec")), obj(item.get("status"))
    node = values.string(spec.get("nodeName"))
    phase = status.get("phase")
    if node is None or phase in ("Succeeded", "Failed"):
        return []
    if phase == "Pending" and not _has_volumes(item):
        return []
    pod = obj(item.get("metadata")).get("name")
    named = {
        values.string(place.get("name"))
        for containers in ("initContainers", "containers", "ephemeralContainers")
        for container in objects(spec.get(containers))
        for places in ("volumeMounts", "volumeDevices")
        for place in objects(container.get(places))
    }
    found = []
    for volume in objects(spec.get("volumes")):
        if values.string(volume.get("name")) not in named:
            continue
        name = obj(volume.get("persistentVolumeClaim")).get("claimName")
        if "ephemeral" in volume:
            # Its claim is made with the pod, under this name.
            name = f"{pod}-{volume.get('name')}"
        name = values.string(name)
        if name is not None:
            found.append((name, node))
    return found


def _has_volumes(item):
    """Whether a pod that is Pending has its volumes: the kubelet mounts them
    all before it makes the pod's sandbox, which PodReadyToStartContainers
    says, and before it does anything for a container, its image included."""
    ready = obj(conditions(item).get("PodReadyToStartContainers"))
    if ready.get("status") == "True":
        return True
    # An older cluster does not say it.
    for container in _statuses(obj(item.get("status"))):
        state = obj(container.get("state"))
        reason = obj(state.get("waiting")).get("reason")
        if state.get("running") or state.get("terminated"):
            return True
        if reason not in (None, "ContainerCreating", "PodInitializing"):
            return True
    return False


def pod(item, now, loops):
    """The row; its owner may be a Via, for the reader to resolve. `loops`:
    {uid: since when} of the pods that were looping at the last read."""
    meta, spec, status = (obj(item.get(k)) for k in ("metadata", "spec", "status"))
    phase = status.get("phase")
    ready = obj(conditions(item).get("Ready")).get("status")
    keys = identity(item)
    kill = _last_kill(_ends(status))
    row = {
        **keys,
        "node": values.string(spec.get("nodeName")),
        "created_at": created_at(item),
        "deleting_since": _deleting_since(meta),
        "phase": phase if phase in ("Pending", "Running", "Failed") else "Unknown",
        # No condition yet: it never was ready.
        "ready": {"True": True, "Unknown": None}.get(ready, False),
        "owner": _owner(item),
        "restarts": values.total(
            values.counter(s.get("restartCount")) for s in _statuses(status)
        ),
        "requests": _resources(spec, "requests"),
        "limits": _resources(spec, "limits"),
        "usage": None,
        "last_oom": kill
        and {"container": kill[1], "finished_at": values.moment(kill[0])},
    }
    row["problem"] = _problem(item, row, now, loops.get(keys["uid"]))
    return row


def hold(row, read_at):
    """Hold the date of the row's problem to what can be: a node's clock can be
    ahead of this one, and nothing began after the pods were read, at `read_at`,
    nor before its pod."""
    problem = row["problem"]
    if problem and problem["since"]:
        since = min(problem["since"], read_at)
        problem["since"] = max(since, row["created_at"] or since)


def _deleting_since(meta):
    at = values.seconds(meta.get("deletionTimestamp"))
    grace = values.counter(meta.get("deletionGracePeriodSeconds"))
    # The timestamp is when the grace period ends.
    return None if at is None else values.moment(at - (grace or 0))


def _owner(item):
    reference = controller(item)
    # A static pod is owned by its node, which is no workload.
    if reference is None or reference.get("kind") == "Node":
        return None
    named = owner(reference)
    if named and (
        is_kind(reference, "apps", "ReplicaSet") or is_kind(reference, "batch", "Job")
    ):
        return Via(named["kind"], named["uid"])
    return named


def _resources(spec, side):
    """The sum over what runs together: the containers, and the init
    containers that keep running beside them."""
    running = objects(spec.get("containers"))
    running += [c for c in objects(spec.get("initContainers")) if _is_sidecar(c)]
    amounts = [obj(obj(c.get("resources")).get(side)) for c in running]
    whole = obj(obj(spec.get("resources")).get(side))

    # No request counts as 0; one container without a limit has none for all.
    missing = "0" if side == "requests" else None

    def summed(name, add):
        if name in whole:
            return add(whole[name])
        return add(*(a.get(name, missing) for a in amounts))

    return {
        "cpu_millis": summed("cpu", values.cpu_millis),
        "memory_bytes": summed("memory", values.bytes_of),
    }


def _is_sidecar(container):
    return container.get("restartPolicy") == "Always"


def _statuses(status):
    return objects(status.get("initContainerStatuses")) + objects(
        status.get("containerStatuses")
    )


def _ends(status):
    """(container's name, one of its ends): the present one and the last."""
    for container in _statuses(status):
        for key in ("state", "lastState"):
            end = obj(obj(container.get(key)).get("terminated"))
            if end:
                yield container.get("name"), end


def _last_kill(ends):
    """(when, container, exit code) of the last of `ends`, those of _ends(),
    for lack of memory."""
    kills = [
        (at, container, values.exit_code(end.get("exitCode")))
        for name, end in ends
        if end.get("reason") == "OOMKilled"
        and (at := values.seconds(end.get("finishedAt"))) is not None
        and (container := values.string(name)) is not None
    ]
    return max(kills, key=lambda kill: kill[:2], default=None)


def _containers(spec, status):
    """The containers that count for a problem, init containers first."""
    init = {
        c.get("name") for c in objects(spec.get("initContainers")) if not _is_sidecar(c)
    }
    found = []
    for container in _statuses(status):
        state = obj(container.get("state"))
        now_ended = obj(state.get("terminated"))
        found.append(
            _Container(
                name=values.string(container.get("name")),
                ready=container.get("ready") is True,
                restarted=(values.count(container.get("restartCount")) or 0) > 0,
                done=container.get("name") in init and now_ended.get("exitCode") == 0,
                waiting=obj(state.get("waiting")),
                ended=now_ended
                or obj(obj(container.get("lastState")).get("terminated")),
            )
        )
    return [container for container in found if not container.done]


def _problem(item, row, now, looping_since):
    """The first that applies, or None. The order is the contract's."""
    spec, status = obj(item.get("spec")), obj(item.get("status"))
    if row["deleting_since"] is not None:
        # On its way out, whatever its containers say.
        ends = values.seconds(obj(item.get("metadata")).get("deletionTimestamp"))
        if now - ends > STUCK_AFTER:
            return _described("stuck_deleting", row["deleting_since"])
        return None

    states = conditions(item)
    placed = obj(states.get("PodScheduled"))
    if placed.get("status") == "False" and placed.get("reason") == "Unschedulable":
        return _described(
            "unplaced",
            values.time(placed.get("lastTransitionTime")),
            reason="Unschedulable",
            text=message(placed.get("message")),
        )

    ready = obj(states.get("Ready"))
    since = values.time(ready.get("lastTransitionTime")) or row["created_at"]
    containers = _containers(spec, status)

    for code, reasons in (("image", _IMAGE_REASONS), ("config", _CONFIG_REASONS)):
        for container in containers:
            reason = container.waiting.get("reason")
            if reason in reasons:
                text = container.waiting.get("message")
                if code == "image":
                    text = message(text)
                elif reason == "CreateContainerConfigError":
                    text = config_message(text)
                else:
                    # The container runtime's own words, which can quote the
                    # command line.
                    text = None
                return _described(code, since, container, spec, reason, text)

    container = _looping(containers, row["ready"], now)
    if container is not None:
        # The word of the last end, which holds from one wait to the next.
        reason = values.string(container.ended.get("reason")) or "CrashLoopBackOff"
        # A container without a readiness probe is ready at each start, so
        # Kubernetes' own date moves with each crash.
        since = min(filter(None, (since, looping_since)), default=None)
        return _described("crash_loop", since, container, spec, reason)

    # Not of a container that ended well since, as an init container does.
    kill = _last_kill((c.name, c.ended) for c in containers)
    if row["ready"] and kill and now - kill[0] < OOM_WINDOW:
        at, name, exit_code = kill
        return {
            "code": "oom",
            "container": name,
            "reason": "OOMKilled",
            "message": None,
            "since": values.moment(at),
            "exit_code": exit_code,
            "memory_limit_bytes": _memory_limit(spec, name),
        }

    if row["ready"] is False and since is not None:
        if now - values.seconds(since) >= NOT_READY_AFTER:
            unready = next((c for c in containers if not c.ready), None)
            waiting = unready.waiting if unready else {}
            reason = (
                values.string(status.get("reason"))  # "Evicted"
                or values.string(waiting.get("reason"))
                or values.string(ready.get("reason"))
            )
            return _described("not_ready", since, unready, spec, reason)
    return None


def _described(code, since, container=None, spec=None, reason=None, text=None):
    ended = container.ended if container else {}
    killed = ended.get("reason") == "OOMKilled"
    return {
        "code": code,
        "container": container.name if container else None,
        "reason": reason,
        "message": text,
        "since": since,
        "exit_code": values.exit_code(ended.get("exitCode")),
        "memory_limit_bytes": _memory_limit(spec, container.name) if killed else None,
    }


def _looping(containers, pod_ready, now):
    """The container that keeps ending, or None. Between two waits it reads
    Running, so its last end counts too."""
    recent = []
    for container in containers:
        if container.waiting.get("reason") == "CrashLoopBackOff":
            recent.append(container)
        elif container.restarted and pod_ready is not True:
            at = values.seconds(container.ended.get("finishedAt"))
            if at is not None and now - at < LOOP_WINDOW:
                recent.append(container)
    # The one that keeps the pod from being ready, when it can be told.
    return min(recent, key=lambda container: container.ready, default=None)


def crashed_lately(item, now):
    """Whether a container keeps ending, though the pod can read ready until
    the next time."""
    containers = _containers(obj(item.get("spec")), obj(item.get("status")))
    return _looping(containers, None, now) is not None


def _memory_limit(spec, name):
    for container in objects(spec.get("containers")) + objects(
        spec.get("initContainers")
    ):
        if values.string(container.get("name")) == name:
            limits = obj(obj(container.get("resources")).get("limits"))
            return values.bytes_of(limits.get("memory"))
    return None
