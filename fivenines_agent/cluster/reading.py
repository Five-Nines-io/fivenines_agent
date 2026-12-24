"""One whole read of the cluster: the nine sections (contract, section 3).

    reader = Reader.of(settings)
    reader.read(time.monotonic() + 45)

Objects become rows as they come, and a list never holds more than about twice
its cap, so memory follows what is sent and not what the cluster holds. Only
the warnings keep a short entry for each (object, reason), to add them up.
"""

import os
import time

from fivenines_agent.cluster import pods, rows, usage, values
from fivenines_agent.cluster.api import (
    METADATA_ONLY,
    PAGE_LIMIT,
    ApiClient,
    ApiServer,
    ReadError,
    defect,
)
from fivenines_agent.cluster.fit import fit, is_problem
from fivenines_agent.cluster.settings import SKIP_VERIFY
from fivenines_agent.cluster.values import obj
from fivenines_agent.debug import log

# What is kept of the time given, for the work after the last answer.
_LAST_WORK = 1

CAPS = {
    "nodes": 500,
    "deployments": 3000,
    "statefulsets": 3000,
    "daemonsets": 3000,
    "cronjobs": 1000,
    "jobs": 1000,
    "pods": 10000,
    "volumes": 3000,
    "warnings": 200,
}
SECTIONS = tuple(CAPS)
PROBLEMS_FIRST = ("jobs", "pods")

# All that is ever asked, with a GET. The rights the agent is given say the
# same: a path added here needs one there.
KUBE_SYSTEM = "/api/v1/namespaces/kube-system"
VERSION_PATH = "/version"
PATHS = {
    "nodes": "/api/v1/nodes",
    "deployments": "/apis/apps/v1/deployments",
    "statefulsets": "/apis/apps/v1/statefulsets",
    "daemonsets": "/apis/apps/v1/daemonsets",
    "replicasets": "/apis/apps/v1/replicasets",
    "jobs": "/apis/batch/v1/jobs",
    "cronjobs": "/apis/batch/v1/cronjobs",
    "pods": "/api/v1/pods",
    "volumes": "/api/v1/persistentvolumeclaims",
    "warnings": "/api/v1/events",
    # Only when a kubelet was not read.
    "node_metrics": usage.METRICS_NODES,
    "pod_metrics": usage.METRICS_PODS,
}

# How many warnings keep their text while the events are read.
_TEXTS_KEPT = 5 * CAPS["warnings"]


class _Kept:
    """The rows of a section, the best ranked ones first."""

    def __init__(self, cap):
        self._cap = cap
        self._ranked = []
        self.total = 0
        # How many have a problem, where those come first.
        self.problems = 0

    def add(self, row, *rank):
        # The rows of one rank stay in the order they came.
        self._ranked.append(((*rank, self.total), row))
        self.total += 1
        if len(self._ranked) >= 2 * self._cap:
            self._cut()

    def add_problems_first(self, row, is_problem, *rank):
        self.problems += is_problem
        self.add(row, not is_problem, *rank)

    def _cut(self):
        self._ranked.sort(key=lambda ranked: ranked[0])
        self._ranked = self._ranked[: self._cap]

    def map(self, change):
        """Change each row that is kept."""
        self._cut()
        self._ranked = [(rank, change(row)) for rank, row in self._ranked]

    def rows(self):
        self._cut()
        return [row for _rank, row in self._ranked]


def _now():
    return int(time.time())


def _read_section(name, kept):
    items = kept.rows()
    section = {
        "status": "ok" if kept.total == len(items) else "truncated",
        "read_at": values.moment(_now()),
        "total": kept.total,
        "error": None,
    }
    if name in PROBLEMS_FIRST:
        section["problems_complete"] = kept.problems <= len(items)
    section["items"] = items
    return section


def _failed_section(name, error):
    section = {
        "status": "error",
        "read_at": values.moment(_now()),
        "total": None,
        "error": error,
    }
    if name in PROBLEMS_FIRST:
        section["problems_complete"] = None
    section["items"] = None
    return section


class Reader:
    """Reads a cluster again and again. No row is kept from one read to the
    next: only what a read cannot tell by itself."""

    def __init__(self, server, own_node, verify_kubelets=True):
        self.server = server
        self.own_node = own_node
        self.verify_kubelets = verify_kubelets
        # The node whose kubelet is asked first.
        self.first_kubelet = ""
        # {uid of a pod: since when it loops}
        self.loops = {}
        # {what: why it was not read}, to say each failure once.
        self._failures = {}
        # The call to the API server that a read gave up on, a thread. The loop
        # judges how long it may last.
        self.left_behind = None
        # Whether the last read ended without a thread to ask in.
        self.no_thread = False

    @classmethod
    def of(cls, settings):
        """The one of the cluster this pod runs in, for its whole life."""
        if not settings.verify_kubelets:
            log(
                f"kubernetes: {SKIP_VERIFY} is on: the certificate of a kubelet is"
                " not checked, and the agent's token is sent to whatever answers at"
                " a node's address: with it, one reads what the agent reads and,"
                " in its namespace, reads and changes the Secret it keeps",
                "warn",
            )
        account = settings.service_account
        server = ApiServer(
            settings.kubernetes_url,
            os.path.join(account, "token"),
            os.path.join(account, "ca.crt"),
        )
        return cls(server, settings.node, settings.verify_kubelets)

    def read(self, deadline):
        """{"cluster": ..., and the nine sections by name}, what a push holds
        beside contract, sent_at and agent, plus cluster.uid_error: why
        cluster.uid is None. `deadline` is on time.monotonic().

        Whatever the cluster answers, or does not, is in there; an exception
        is a defect of this program.
        """
        if self.left_behind is not None and self.left_behind.is_alive():
            # No other call behind it.
            deadline = 0
        with ApiClient(self.server, deadline - _LAST_WORK) as api:
            try:
                reading = _Pass(self, api).run()
            finally:
                self.left_behind = api.abandoned or self.left_behind
                self.no_thread = api.no_thread
        fit(reading)
        return reading

    def note(self, what, failure=None, detailed=None):
        """Say that `what` was not read, once for as long as it lasts, whatever
        becomes of `detailed`, the longer way to say it."""
        if failure is None:
            if self._failures.pop(what, None) is not None:
                log(f"kubernetes: {what} read again", "info")
            return
        level = "debug" if self._failures.get(what) == str(failure) else "error"
        self._failures[what] = str(failure)
        log(f"kubernetes: {what} not read: {detailed or failure}", level)


class _Pass:
    """One read: what a section leaves for another lives here."""

    def __init__(self, reader, api):
        self._reader = reader
        self._api = api
        self._sections = {}
        # {name of a node: (address, port) of its kubelet}
        self._kubelets = {}
        # {(namespace, claim): {node: True}}; None while the pods are not read.
        self._mounts = None
        # The ReplicaSets and Jobs that own a listed pod, and what owns them:
        # {(namespace, uid): a pod's owner}. An owner is in its own namespace:
        # a uid from another one is a mistake, or a lie.
        self._wanted = set()
        self._owners = {"ReplicaSet": {}, "Job": {}}
        # {uid of a pod: since when it loops}, of those between two crashes.
        self._between = {}
        # {(namespace, uid) of a CronJob: its last_run}
        self._runs = {}

    def run(self):
        namespace, uid_error = self._one("the kube-system namespace", KUBE_SYSTEM)
        uid = values.uuid(obj(namespace.get("metadata")).get("uid"))
        if uid is None and uid_error is None:
            uid_error = "bad_json"
        version, _error = self._one("the version", VERSION_PATH)
        if self._api.silent:
            # Neither got a word back: each list would wait as long.
            error = self._api.state["error"]
            self._sections = {name: _failed_section(name, error) for name in SECTIONS}
        else:
            self._lists()
            self._usage()
        cluster = {
            "uid": uid,
            "uid_error": uid_error,
            "git_version": values.string(version.get("gitVersion")),
            "api_cert_not_after": values.moment(self._api.certificate_end),
            "api": self._api.state,
        }
        return {"cluster": cluster, **{n: self._sections[n] for n in SECTIONS}}

    def _one(self, what, path):
        """(the object, None), or ({}, why it was not read)."""
        try:
            found = self._api.get(path)
        except ReadError as e:
            self._reader.note(what, e)
            return {}, e.error
        self._reader.note(what)
        return found, None

    def _lists(self):
        if not self._read("nodes", self._nodes):
            self._kubelets.clear()
        self._read("deployments", self._plain(rows.deployment))
        self._read("statefulsets", self._plain(rows.statefulset))
        self._read("daemonsets", self._plain(rows.daemonset))
        # The pods first, then the owners: one made in between is there.
        pods_read = self._read("pods", self._pods)
        for row in self._sections["pods"]["items"] or ():
            if isinstance(row["owner"], pods.Via):
                self._wanted.add((row["namespace"], row["owner"].uid))
        owners_read = pods_read and self._read("replicasets", self._replicasets)
        jobs_read = self._read("jobs", self._jobs)
        if pods_read and not (owners_read and jobs_read):
            self._sections["pods"] = _failed_section("pods", "owners_unread")
        elif pods_read:
            self._finish_pods()
        self._read("cronjobs", self._plain(lambda i: rows.cronjob(i, self._runs)))
        if not jobs_read and self._sections["cronjobs"]["items"] is not None:
            self._sections["cronjobs"] = _failed_section("cronjobs", "owners_unread")
        self._read("volumes", self._plain(lambda i: rows.volume(i, self._mounts)))
        self._read("warnings", self._warnings, {"fieldSelector": "type!=Normal"})

    def _read(self, name, take, params=None):
        """Read the list `name` whole into its section, or make it an error;
        whether it was read. take(items, kept) turns the objects into rows."""
        accept = {"accept": METADATA_ONLY} if name == "replicasets" else {}
        for last in (False, True):
            kept = _Kept(CAPS.get(name, 1))
            try:
                take(self._api.objects(PATHS[name], params, **accept), kept)
                self._sections[name] = _read_section(name, kept)
                self._reader.note(name)
                return True
            except ReadError as e:
                # Without the frames of its traceback, which hold the page.
                failure = e.with_traceback(None)
            except Exception as e:
                # It costs this section, not the push.
                failure = defect(e)
            if failure.error != "expired" or last:
                break
            # The list changed too much between two pages: once more, whole.
        self._sections[name] = _failed_section(name, failure.error)
        self._reader.note(name, failure)
        return False

    @staticmethod
    def _plain(row):
        def take(items, kept):
            for item in items:
                kept.add(row(item))

        return take

    def _usage(self):
        """Fill what the kubelets and metrics.k8s.io know into the rows, which
        say "unknown" until then."""
        node_rows, pod_rows, volume_rows = (
            self._sections[name]["items"] or () for name in ("nodes", "pods", "volumes")
        )
        try:
            measures = usage.Measures(pod_rows, volume_rows, self._mounts)
            read, unread = self._ask_kubelets(measures.keep)
            # Without a list of the nodes, no kubelet was asked.
            whole = self._kubelets and not unread
            metrics = usage.NOTHING if whole else self._ask_metrics(node_rows, pod_rows)
            for row in node_rows:
                usage.fill_node(row, read, unread, metrics)
            for row in pod_rows:
                usage.fill_pod(row, read, metrics)
            for row in volume_rows:
                usage.fill_volume(row, read, measures)
        except Exception as e:
            # It costs the figures, not the push.
            self._reader.note("the usage", defect(e))
        else:
            self._reader.note("the usage")

    def _ask_kubelets(self, keep):
        reader = self._reader
        read, unread, reader.first_kubelet = usage.ask_kubelets(
            reader.server,
            reader.verify_kubelets,
            self._kubelets,
            reader.first_kubelet,
            time.monotonic() + self._api.left() - usage.METRICS_TIME,
            keep,
        )
        if self._kubelets:
            reader.note("the kubelets", *usage.describe(unread) if unread else ())
        return read, unread

    def _ask_metrics(self, node_rows, pod_rows):
        """One of the two lists may be there without the other."""
        found = []
        for what, ask, of in (
            ("nodes", usage.node_metrics, node_rows),
            ("pods", usage.pod_metrics, pod_rows),
        ):
            if not of:
                # Its list failed: nothing to fill, and time for the other.
                found.append({})
                continue
            failure = None
            try:
                found.append(ask(self._api, of))
            except ReadError as e:
                # Without the frames of its traceback, which hold the page.
                failure = e.with_traceback(None)
                found.append({})
            self._reader.note(f"the {what} of metrics.k8s.io", failure)
        return usage.Metrics(*found)

    def _nodes(self, items, kept):
        self._kubelets.clear()
        for item in items:
            row = rows.node(item)
            self._kubelets[row["name"]] = rows.kubelet_endpoint(item)
            kept.add(
                row,
                row["name"] != self._reader.own_node,
                row["created_at"] or "9999",
            )

    def _pods(self, items, kept):
        mounts = {}
        self._between.clear()
        for item in items:
            # After the answer that holds it: a pod can be younger than the call.
            now = _now()
            if pods.is_listed(item, now):
                row = pods.pod(item, now, self._reader.loops)
                kept.add_problems_first(row, is_problem("pods", row))
                since = self._reader.loops.get(row["uid"])
                if since and pods.crashed_lately(item, now):
                    self._between[row["uid"]] = since
            namespace = values.string(obj(item.get("metadata")).get("namespace"))
            for claim, node in pods.claims(item):
                mounts.setdefault((namespace, claim), {})[node] = True
        self._mounts = mounts

    def _finish_pods(self):
        """Name each pod's workload, and remember since when pods loop."""
        loops, section = self._between, self._sections["pods"]
        for row in section["items"]:
            owner = row["owner"]
            if isinstance(owner, pods.Via):
                gone = {"kind": owner.kind, "name": None, "uid": owner.uid}
                key = (row["namespace"], owner.uid)
                row["owner"] = self._owners[owner.kind].get(key, gone)
            if row["problem"] and row["problem"]["code"] == "crash_loop":
                # As Kubernetes dates it: held to this clock, it would keep the
                # date of a clock that was late once.
                loops[row["uid"]] = row["problem"]["since"]
            # Not the time it is now: the owners were read since.
            pods.hold(row, section["read_at"])
        self._reader.loops = loops

    def _replicasets(self, items, _kept):
        self._owners["ReplicaSet"].clear()
        for item in items:
            self._note_owner("ReplicaSet", item, rows.identity(item))

    def _note_owner(self, kind, item, keys):
        """Whose pods `item`'s are: its own controller's, or its own."""
        key = (keys["namespace"], keys["uid"])
        if key in self._wanted:
            own = {"kind": kind, "name": keys["name"], "uid": keys["uid"]}
            above = rows.controller(item)
            owner = own if above is None else rows.owner(above)
            self._owners[kind][key] = owner

    def _jobs(self, items, kept):
        self._runs.clear()
        self._owners["Job"].clear()
        for item in items:
            row = rows.job(item)
            self._note_owner("Job", item, row)
            above = rows.controller(item)
            cronjob = None
            if above is not None and rows.is_kind(above, "batch", "CronJob"):
                cronjob = values.uuid(above.get("uid"))
            if cronjob:
                self._note_run((row["namespace"], cronjob), row)
            else:
                at = values.seconds(row["finished_at"] or row["started_at"])
                done = row["state"] == "complete"
                kept.add_problems_first(row, is_problem("jobs", row), done, -(at or 0))

    def _note_run(self, cronjob, row):
        """Keep the run of a CronJob that finished last."""
        known = self._runs.get(cronjob, {"finished_at": None})
        if row["state"] in ("complete", "failed") and (
            (known["finished_at"] or "") <= (row["finished_at"] or "")
        ):
            self._runs[cronjob] = rows.last_run(row)

    def _warnings(self, items, kept):
        """One row per object and reason; its text is the newest event's."""
        groups = {}
        for number, item in enumerate(items, 1):
            if number % PAGE_LIMIT == 0:
                _drop_old_texts(groups)
            event = rows.warning(item)
            if event is None:
                continue
            key, at, count, text = event
            group = groups.setdefault(key, [at, 0, text])
            if at >= group[0]:
                group[0], group[2] = at, text
            group[1] += count
        for key, (at, count, text) in groups.items():
            kept.add((key, at, count, text), -at)

        def row(event):
            # A text can take a while, and no call looks at the clock here.
            if self._api.left() <= -_LAST_WORK / 2:
                raise ReadError("deadline", "cut")
            return rows.warning_row(event)

        # The texts are read last, for the few that leave.
        kept.map(row)


def _drop_old_texts(groups):
    """Only the newest warnings leave: the others lose their text at once."""
    if sum(group[2] is not None for group in groups.values()) > 2 * _TEXTS_KEPT:
        newest = sorted(groups.values(), key=lambda group: -group[0])
        for group in newest[_TEXTS_KEPT:]:
            group[2] = None
