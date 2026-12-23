"""What nodes, pods and volumes use, put into the rows of a reading.

Each node's kubelet is asked, a few at a time. metrics.k8s.io, when the cluster
serves it, stands in for those that were not read: CPU and memory, no disk.
A figure nobody gives is null.
"""

import bisect
import collections
import time
from concurrent.futures import ThreadPoolExecutor

from fivenines_agent.cluster import values
from fivenines_agent.cluster.api import ReadError, defect
from fivenines_agent.cluster.kubelet import KubeletClient, Usage
from fivenines_agent.cluster.values import obj, objects

METRICS_NODES = "/apis/metrics.k8s.io/v1beta1/nodes"
METRICS_PODS = "/apis/metrics.k8s.io/v1beta1/pods"

AT_ONCE = 8
CALL_TIMEOUT = 5
ALL_TIMEOUT = 20
# What the kubelets leave of a read's time to metrics.k8s.io.
METRICS_TIME = 5

# A volume's capacity goes past its claim by what a disk is rounded up to.
_OWN_AT_MOST = 1.2

_NOT_ASKED = ReadError("deadline", "not asked")


def ask_kubelets(server, verify, endpoints, first, deadline):
    """({node: Summary}, {node: ReadError}, the node to begin with next time).

    `endpoints` is {node: (address, port)}. They are asked in the order of
    their names from `first` on, so that when the time does not suffice for
    all, the next read begins where this one stopped.
    """
    names = sorted(endpoints)
    start = bisect.bisect_left(names, first)
    names = names[start:] + names[:start]
    try:
        client = KubeletClient(server, verify)
    except ReadError as e:
        return {}, dict.fromkeys(names, e), first
    deadline = min(deadline, time.monotonic() + ALL_TIMEOUT)

    def ask(name):
        address, port = endpoints[name]
        if address is None or port is None:
            return ReadError("unreachable", "no address")
        until = time.monotonic() + CALL_TIMEOUT
        if deadline <= time.monotonic():
            return _NOT_ASKED
        try:
            return client.summary(address, port, min(deadline, until))
        except ReadError as e:
            if e.error == "timeout" and deadline < until:
                return ReadError("deadline", "cut")
            return e
        except Exception as e:
            # It costs this node's figures, not those of the others.
            return defect(e)

    # Every call is over by the deadline, and so is every thread.
    with ThreadPoolExecutor(AT_ONCE, "kubelet") as threads:
        answers = dict(zip(names, threads.map(ask, names)))
    failed = {n: a for n, a in answers.items() if isinstance(a, ReadError)}
    read = {n: a for n, a in answers.items() if n not in failed}
    not_asked = (n for n in names if answers[n] is _NOT_ASKED)
    return read, failed, next(not_asked, first)


def describe(failed):
    """(why kubelets were not read, how many and one of them)."""
    causes = collections.Counter(str(error) for error in failed.values())
    detail = f"{len(failed)} node(s), {min(failed)} for one"
    return ", ".join(sorted(causes)), detail


class Metrics:
    """What metrics.k8s.io says: {node: Usage}, {(namespace, name): Usage}."""

    def __init__(self, nodes, pods):
        self.nodes = nodes
        self.pods = pods


NOTHING = Metrics({}, {})


def ask_metrics(api):
    """ReadError when the cluster does not serve it, or it is broken."""
    nodes = {}
    for items in api.pages(METRICS_NODES):
        for item in items:
            name = values.string(obj(item.get("metadata")).get("name"))
            nodes[name] = _metrics_usage([item])
    pods = {}
    for items in api.pages(METRICS_PODS):
        for item in items:
            meta = obj(item.get("metadata"))
            key = (
                values.string(meta.get("namespace")),
                values.string(meta.get("name")),
            )
            pods[key] = _metrics_usage(objects(item.get("containers")))
    return Metrics(nodes, pods)


def _metrics_usage(parts):
    amounts = [obj(part.get("usage")) for part in parts]
    if not amounts:
        return Usage(None, None)
    return Usage(
        values.cpu_millis(*(a.get("cpu") for a in amounts)),
        values.bytes_of(*(a.get("memory") for a in amounts)),
    )


# Into the rows


def _is_known(usage):
    return usage is not None and usage != (None, None)


def fill_node(row, read, failed, metrics):
    name = row["name"]
    if name in read:
        row["kubelet_cert_not_after"] = read[name].certificate_end
        row["usage"] = {"source": "kubelet", "error": None, **read[name].usage}
        return
    row["usage"]["error"] = failed[name].error
    usage = metrics.nodes.get(name)
    if _is_known(usage):
        row["usage"] |= {"source": "metrics_api", **usage._asdict()}


def fill_pod(row, read, metrics):
    by_name = (row["namespace"], row["name"])
    if row["node"] in read:
        pods = read[row["node"]].pods
        usage = pods.get(row["uid"]) or pods.get(by_name)
    else:
        usage = metrics.pods.get(by_name)
    row["usage"] = usage._asdict() if _is_known(usage) else None


def claims_seen(read):
    """{(namespace, claim): {node: Volume}}."""
    seen = {}
    for node in sorted(read):
        for claim, volume in read[node].volumes.items():
            seen.setdefault(claim, {})[node] = volume
    return seen


def fill_volume(row, read, seen):
    on = seen.get((row["namespace"], row["name"]))
    if on:
        if row["node"] not in on:
            # Mounted on several nodes: one that says something of it.
            row["node"] = min(on)
        volume = on[row["node"]]
        row["usage_missing"] = None
        row["usage"] = {
            "used_bytes": volume.used_bytes,
            "capacity_bytes": volume.capacity_bytes,
            "space": _space(volume, row["requested_bytes"]),
        }
    elif row["node"] in read:
        row["usage_missing"] = "not_reported"


def _space(volume, requested):
    """Whose space it is."""
    if volume.on_node_disk:
        return "node_disk"
    if volume.capacity_bytes is None or requested is None:
        return None
    return "own" if volume.capacity_bytes <= _OWN_AT_MOST * requested else "shared"
