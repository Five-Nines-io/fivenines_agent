"""What nodes, pods and volumes use, put into the rows of a reading.

Each node's kubelet is asked, a few at a time. metrics.k8s.io, when the cluster
serves it, stands in for those that were not read: CPU and memory, no disk.
A figure nobody gives is null.
"""

import bisect
import collections
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from fivenines_agent.cluster import values
from fivenines_agent.cluster.api import ReadError, defect
from fivenines_agent.cluster.kubelet import (
    NO_ANSWER,
    KubeletClient,
    KubeletError,
    Usage,
)
from fivenines_agent.cluster.values import obj, objects

METRICS_NODES = "/apis/metrics.k8s.io/v1beta1/nodes"
METRICS_PODS = "/apis/metrics.k8s.io/v1beta1/pods"

AT_ONCE = 8
CALL_TIMEOUT = 5
ALL_TIMEOUT = 20
# What the kubelets leave of a read's time to metrics.k8s.io.
METRICS_TIME = 5

_NOT_ASKED = KubeletError("deadline", "not asked")


class Measures:
    """What is kept of the kubelets' answers, each as it comes: the figures of
    the pods that are sent, on their own node, and one measure of a volume
    that is sent, however many nodes give one."""

    def __init__(self, pods, volumes, mounts):
        """`pods` and `volumes` are the rows; `mounts` {(namespace, claim): the
        nodes of the pods that mount it}, None when the pods were not read."""
        # {node: the keys of its pods in a Summary}
        self._pods = collections.defaultdict(set)
        for row in pods:
            self._pods[row["node"]] |= {row["uid"], _name_of(row)}
        # {(namespace, claim): the node of its row}
        self._claims = {_name_of(row): row["node"] for row in volumes}
        self._mounts = mounts or {}
        # {(namespace, claim): ((not the node of its row, node), Volume)}
        self.volumes = {}
        self._lock = threading.Lock()

    def keep(self, node, summary):
        """What `summary` is worth once it was gone through."""
        with self._lock:
            for claim, volume in summary.volumes.items():
                # A node is not believed about a volume that no pod of its mounts.
                if claim in self._claims and node in self._mounts.get(claim, ()):
                    found = (node != self._claims[claim], node), volume
                    best = self.volumes.setdefault(claim, found)
                    self.volumes[claim] = min(best, found, key=lambda one: one[0])
        wanted = self._pods.get(node, ())
        pods = {key: summary.pods[key] for key in wanted if key in summary.pods}
        return summary._replace(pods=pods, volumes=None)


def ask_kubelets(server, verify, endpoints, first, deadline, keep):
    """({node: Summary}, {node: KubeletError}, the node to begin with next time).

    `endpoints` is {node: (address, port)}, and keep(node, Summary) gives what
    to keep of an answer. They are asked in the order of their names from
    `first` on, so that when the time does not suffice for all, the next read
    begins with the first one that was cut or not asked: it then has all its
    time. Those asked at once at the start of this read had it already.
    """
    names = sorted(endpoints)
    start = bisect.bisect_left(names, first)
    names = names[start:] + names[:start]
    try:
        client = KubeletClient(server, verify)
    except ReadError as e:
        failure = KubeletError(e.error, e.cause)
        return {}, dict.fromkeys(names, failure), first
    deadline = min(deadline, time.monotonic() + ALL_TIMEOUT)

    def ask(name):
        address, port = endpoints[name]
        if address is None or port is None:
            return KubeletError("unreachable", "no address")
        until = time.monotonic() + CALL_TIMEOUT
        if deadline <= time.monotonic():
            return _NOT_ASKED
        try:
            return keep(name, client.summary(name, address, port, min(deadline, until)))
        except KubeletError as e:
            # Its traceback would hold the answer until the end of the read.
            failure = e.with_traceback(None)
            if failure.cause == NO_ANSWER and deadline < until:
                return KubeletError("deadline", "cut", failure.certificate_end)
            return failure
        except Exception as e:
            # It costs this node's figures, not those of the others.
            failure = defect(e)
            return KubeletError(failure.error, failure.cause)

    answers = {}
    waiting = iter(names)

    def work():
        for name in waiting:
            answers[name] = ask(name)

    # Every thread has ended when this is left.
    with ThreadPoolExecutor(AT_ONCE, "kubelet") as threads:
        try:
            for _ in range(AT_ONCE - 1):
                threads.submit(work)
        except RuntimeError:
            # The pod may not start another: fewer nodes at once, then.
            pass
        work()
    failed = {n: a for n, a in answers.items() if isinstance(a, KubeletError)}
    read = {n: a for n, a in answers.items() if n not in failed}
    late = [n for n in names if n in failed and failed[n].error == "deadline"]
    had_all = [n for n in names[:AT_ONCE] if answers[n] is not _NOT_ASKED]
    again = [n for n in late if n not in had_all]
    return read, failed, (again + late + [first])[0]


def describe(failed):
    """(why kubelets were not read, the same with how many and one of them)."""
    names = collections.defaultdict(list)
    for name, error in failed.items():
        names[str(error)].append(name)
    causes = sorted(names)
    return ", ".join(causes), "; ".join(
        f"{cause}: {len(names[cause])} node(s), {min(names[cause])} for one"
        for cause in causes
    )


class Metrics:
    """What metrics.k8s.io says: {(None, node): Usage}, {(namespace, name):
    Usage}."""

    def __init__(self, nodes, pods):
        self.nodes = nodes
        self.pods = pods


NOTHING = Metrics({}, {})


def node_metrics(api, rows):
    """{node: Usage} for `rows`. ReadError when the cluster does not serve
    them, or cannot."""
    return _metrics(api, METRICS_NODES, {(None, r["name"]): r for r in rows})


def pod_metrics(api, rows):
    """The same for the pods, by (namespace, name)."""
    return _metrics(api, METRICS_PODS, {_name_of(row): row for row in rows})


def _metrics(api, path, rows):
    found = {}
    # The whole list in one answer: a limit is nothing to metrics-server.
    for item in api.objects(path, whole=True):
        meta = obj(item.get("metadata"))
        key = values.string(meta.get("namespace")), values.string(meta.get("name"))
        if key not in rows:
            continue
        born, taken = rows[key]["created_at"], values.time(item.get("timestamp"))
        # They have a name and no uid: a sample from before the pod is that of
        # the one it replaces.
        if born and taken and taken >= born:
            parts = [item] if "usage" in item else objects(item.get("containers"))
            found[key] = _metrics_usage(parts)
    return found


def _metrics_usage(parts):
    amounts = [obj(part.get("usage")) for part in parts]
    if not amounts:
        return Usage(None, None)
    return Usage(
        values.cpu_millis(*(a.get("cpu") for a in amounts)),
        values.bytes_of(*(a.get("memory") for a in amounts)),
    )


# Into the rows


def _name_of(row):
    return row["namespace"], row["name"]


def _is_known(usage):
    return usage is not None and usage != (None, None)


def fill_node(row, read, failed, metrics):
    name = row["name"]
    if name in read:
        row["kubelet_cert_not_after"] = read[name].certificate_end
        row["usage"] = {"source": "kubelet", "error": None, **read[name].usage}
        return
    row["kubelet_cert_not_after"] = failed[name].certificate_end
    row["usage"]["error"] = failed[name].error
    usage = metrics.nodes.get((None, name))
    if _is_known(usage):
        row["usage"] |= {"source": "metrics_api", **usage._asdict()}


def fill_pod(row, read, metrics):
    by_name = _name_of(row)
    if row["node"] is None:
        # It runs nowhere yet: a sample under its name is that of another.
        usage = None
    elif row["node"] in read:
        pods = read[row["node"]].pods
        usage = pods.get(row["uid"]) or pods.get(by_name)
    else:
        usage = metrics.pods.get(by_name)
    row["usage"] = usage._asdict() if _is_known(usage) else None


def fill_volume(row, read, measures):
    found = measures.volumes.get(_name_of(row))
    if found:
        # Mounted on several nodes: one that says something of it.
        (_other, row["node"]), volume = found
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
    # At most 1.2 times the claim, by what a disk is rounded up to. In whole
    # numbers: a float is wrong by some bytes on a big disk.
    return "own" if 5 * volume.capacity_bytes <= 6 * requested else "shared"
