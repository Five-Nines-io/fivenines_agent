"""The loop of the Kubernetes agent: a turn each minute reads the cluster, then
enrolls it or pushes its state, and does what the answer says
(docs/kubernetes-contract.md, section 1).

    turn: secret known? -- no --> there is none ----> enroll with the key
              |                                              |
              +-- a copy (409) --> enroll with the secret ---+
              |                                              v
              +------------------> push <---- the secret, kept in the Secret

- One turn at a time, on this thread. What can block (the reading, the calls)
  runs on a worker that is waited for a bounded time only; one that outlives
  it is left alone, and nothing of its kind starts before it ends.
- Turns start on a grid, so the time a turn takes never moves the next one; a
  turn that runs into the next skips it.
- Nothing is queued: a push that fails is dropped with its `seq`.
- Right before each call, _ask() reads the mounted files again: while they, or
  the API's last answer, name another server, nothing is sent. Elsewhere says
  so, and ends the turn wherever it is met.
- What is logged never holds the text of an exception or of an answer.
"""

import math
import os
import re
import time
import traceback
import uuid
from contextlib import contextmanager
from pathlib import Path

from fivenines_agent.bounded import WorkerTimeout, call_bounded
from fivenines_agent.cli import VERSION
from fivenines_agent.cluster import door
from fivenines_agent.cluster.door import MINUTE, NoAnswer
from fivenines_agent.cluster.vault import (
    Elsewhere,
    Vault,
    VaultError,
    may_go,
    of_one_version,
    read_address,
    read_file,
    shown,
)
from fivenines_agent.debug import log

SECTIONS = (
    "nodes",
    "deployments",
    "statefulsets",
    "daemonsets",
    "cronjobs",
    "jobs",
    "pods",
    "volumes",
    "warnings",
)
NODE_FIELDS = ("uid", "name", "ready", "internal_ip", "machine_digest", "boot_digest")
MAX_NODES = 500
KUBE_SYSTEM = "the namespace kube-system"
API_CALL = "A call to the cluster's API"

# The whole reading, and how long past it read() may take to hand it over.
READING_SECONDS = 45
READING_GRACE = 2
# A call to our server gets what is left of the minute, within these.
CALL_SECONDS_MIN = 10
CALL_SECONDS_MAX = 30
PATCH_SECONDS = 10
# How long past its own timeouts a call may take: names are resolved, and each
# address tried, outside them.
CALL_GRACE = 2

# The longest the liveness file stays untouched while the loop waits.
SLICE = 30
# A worker still blocked after this: the file is no longer touched, so that
# Kubernetes starts the pod again.
STUCK_SECONDS = 180
# The same trouble is logged again after this (an hour, less the jitter).
REPEAT_SECONDS = 55 * MINUTE


# Kubernetes renews a mounted file within a minute and a half. Until then it can
# be behind the address this process started with, or the API's answer; after
# it, the address is behind, and one new start puts it right.
MOVED_SECONDS = 120

# What a header can carry.
_KEY = re.compile(r"[!-~]+")


class _Stuck(Exception):
    """A worker outlived its time, or one of an earlier turn still runs."""


class _Moved(Exception):
    """The enrollment key is for another server than this process's."""


def failure(what, error):
    """What to log of a defect of ours: the exception's type and place. Its
    text is left out, since it can hold anything."""
    frames = "".join(traceback.format_tb(error.__traceback__))
    return f"{what}: {type(error).__name__} (its text is left out)\n{frames}"


def _unreadable(what, error, verbs):
    right = f"; the agent's ClusterRole must allow {verbs}" * (error == "forbidden")
    return f"{what} could not be read ({error}{right})"


def _utc(seconds):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(seconds))


def _unread(now):
    """What is pushed when read() did not come back in time."""
    failed = {
        "status": "error",
        "read_at": now,
        "total": None,
        "error": "deadline",
        "items": None,
    }
    reading = {name: dict(failed) for name in SECTIONS}
    for name in ("pods", "jobs"):
        reading[name]["problems_complete"] = None
    reading["cluster"] = {
        "uid": None,
        "uid_error": "deadline",
        "git_version": None,
        "api_cert_not_after": None,
        "api": {"status": "unreachable", "error": "deadline"},
    }
    return reading


def _described(git_version, nodes_total):
    """ "k3s, 3 nodes", for a cluster nobody named."""
    version = (git_version or "").lower()
    kind = next(
        (
            name
            for mark, name in (
                ("+k3s", "k3s"),
                ("+rke2", "RKE2"),
                ("-eks", "EKS"),
                ("-gke", "GKE"),
            )
            if mark in version
        ),
        "Kubernetes",
    )
    return f"{kind}, {nodes_total} nodes"


class Loop:
    """`read(deadline)` gives {"cluster": {uid, uid_error, git_version,
    api_cert_not_after, api}} and the sections, before `deadline` on the
    monotonic clock. A call that read() gave up on and that still runs is what
    `left_behind()` gives, a thread or None: read() comes back in time all the
    same, so nothing else says that it is stuck. Nor does it say more than
    "unreachable" when it found no thread to ask in, which `no_thread()` tells
    of the last one. `clock` is what the time module is."""

    def __init__(
        self,
        settings,
        read,
        left_behind=lambda: None,
        no_thread=lambda: False,
        clock=time,
        bounded=call_bounded,
    ):
        self.settings = settings
        self._reader = read
        self._left_behind = left_behind
        self._no_thread = no_thread
        self._clock = clock
        self._call_bounded = bounded
        self._vault = Vault(settings)
        self._run_id = str(uuid.uuid4())
        self._seq = 0
        # The cluster's secret, once read or received; never unset, so the key
        # does not serve again in this process.
        self._secret = None
        self._unsaved = False  # it is not in the Secret yet
        self._sent = None  # the credential of the last call
        self._refused = False  # and its answer refused that one
        self._copy = False  # the next call enrolls as a copy
        # The secrets that got a 401, and no answer that knows them since, or
        # gave way to another one. The mounted file can still hold one of them,
        # which nobody put there since.
        self._spent = set()
        # The secret the server gave last, when another one found in the Secret
        # serves instead: another agent can have put it there, already replaced.
        self._set_aside = None
        self._uid = None
        self._workers = {}  # what -> (worker left running, since when)
        self._no_worker_since = None  # since when none can start
        # (the first, the last) of the readings in a row that found no thread
        self._starved = None
        self._said = {}  # subject -> (text, when)
        self._told = None  # (what the API's answer said, when), _patch's own
        self._moved_since = None  # since when the key is for another server
        self._later = None  # the lines _logged_after() holds

    def run(self):
        """Until a signal, or until the enrollment key is for another server:
        Kubernetes then starts the process again, with the address of now."""
        due = self._clock.monotonic()
        try:
            while True:
                due = self._turn_and_wait(due)
        except _Moved as e:
            log(str(e), "warn")

    def _turn_and_wait(self, due):
        now = self._clock.monotonic()
        # From when it was due, so nothing drifts; from now when it starts late
        # (a machine that was starved).
        started = due if 0 <= now - due < 1 else now
        self._touch()
        try:
            due = self._turn(started)
        except _Moved:
            raise
        except Exception as e:
            self._say("defect", failure("This turn failed", e))
            due = started + MINUTE
        return self._wait(started, self._on_grid(started, due))

    def _on_grid(self, started, due):
        """`due`, or the first turn after now when that one is past."""
        late = self._clock.monotonic() - due
        if late <= 0:
            return due
        step = min(due - started, MINUTE)
        return due + math.ceil(late / step) * step

    def _wait(self, started, due):
        """Until `due`, or sooner with another secret: one turn a minute at
        most all the same. When it was. A turn can be a day away, and the
        secret is written again each minute until it is kept."""
        write = started + MINUTE
        while (left := due - self._clock.monotonic()) > 0:
            self._touch()
            try:
                # Only a refusal's wait is cut short: any other answer keeps its
                # own delay, and the secret that the server knows.
                if self._refused and self._replaced():
                    self._refused = False
                    self._fine("server")  # a second refusal is said too
                    due = max(started + MINUTE, self._clock.monotonic())
                    continue
                if self._unsaved and self._clock.monotonic() >= write:
                    write = self._clock.monotonic() + MINUTE
                    if self._save():  # which of the two works is asked at once
                        due = max(started + MINUTE, self._clock.monotonic())
                    continue
            except Elsewhere as e:
                self._say("secret", str(e))
            self._clock.sleep(min(left, SLICE))
        return due

    def _replaced(self):
        """After a refusal: whether the next call has something else to send
        than what was refused. A secret that a person put in the Secret since
        is taken here; the next turn reads the key again by itself."""
        try:
            secret = self._vault.read()
            if self._secret is None:
                return secret is not None or self._key() != self._sent
        except Elsewhere:
            raise
        except VaultError:
            return False  # what was refused stays, and is asked with again
        if secret in (None, self._secret) or secret in self._spent:
            return False
        if self._unsaved and self._secret not in self._spent:
            return False  # known to the server and here alone: _save() decides
        self._take_other(secret)
        return True

    def _take_other(self, secret):
        self._say("secret", "The Secret holds another secret: using it", "info")
        self._take(secret)

    def _take(self, secret):
        """Go on with `secret`: the one before it does not serve again."""
        self._spent.add(self._secret)
        self._spent.discard(secret)
        self._secret, self._copy = secret, False
        self._unsaved = self._refused = False

    def _touch(self):
        """The liveness probe looks at the age of this file: it says that the
        loop turns, never that a push got through."""
        now = self._clock.monotonic()
        # Each time: a reading that outlives its own time leaves it later.
        self._watch_left_behind()
        since = now if self._no_worker_since is None else self._no_worker_since
        first, last = self._starved or (0, 0)
        if max(now - since, last - first) > STUCK_SECONDS:
            self._say("liveness", "No thread can start: waiting to be restarted")
            return
        for what, (worker, since) in self._workers.items():
            if worker.is_alive() and now - since > STUCK_SECONDS:
                self._say("liveness", f"{what} is stuck: waiting to be restarted")
                return
        try:
            Path(self.settings.liveness_file).touch()
            self._fine("liveness")
        except OSError as e:
            self._say(
                "liveness",
                f"Cannot touch {self.settings.liveness_file} ({type(e).__name__})",
            )

    def _say(self, subject, message, level="error"):
        """Log `message` when it is new for its subject, then each hour."""
        now = self._clock.monotonic()
        last, when = self._said.get(subject, (None, 0))
        if message != last or now - when >= REPEAT_SECONDS:
            self._said[subject] = (message, now)
            if self._later is None:
                log(message, level)
            else:
                self._later.append((message, level))

    @contextmanager
    def _logged_after(self):
        """What is said inside is logged at the end."""
        self._later = []
        try:
            yield
        finally:
            later, self._later = self._later, None
            for message, level in later:
                log(message, level)

    def _fine(self, subject):
        """The trouble is over: the next one is logged at once."""
        self._said.pop(subject, None)

    def _bounded(self, what, call, seconds):
        """call(), or _Stuck once `seconds` have passed. Never two at once."""
        if what in self._workers:
            if self._workers[what][0].is_alive():
                raise _Stuck(f"{what} of an earlier turn still runs")
            del self._workers[what]
        began = []

        def begin():
            began.append(True)
            return call()

        try:
            return self._call_bounded(begin, seconds, what)
        except WorkerTimeout as e:
            began.append(True)
            self._workers[what] = (e.worker, self._clock.monotonic())
        finally:
            # The pod's limit of processes, reached for good.
            if began:
                self._no_worker_since = None
            elif self._no_worker_since is None:
                self._no_worker_since = self._clock.monotonic()
        raise _Stuck(f"{what} took more than {seconds:.0f} seconds")

    # One turn

    def _turn(self, started):
        """Read, then call. When the next turn is due."""
        try:
            return self._read_and_call(started)
        except VaultError as e:
            self._say("secret", str(e))
            return started + MINUTE

    def _read_and_call(self, started):
        key = None
        if self._secret is None:
            self._secret = self._vault.read()
            key = self._key() if self._secret is None else None
            self._fine("secret")
        else:
            self._look()
            if self._refused or self._secret in self._spent:
                self._replaced()
        self._save()
        reading = self._read()
        if reading is None:
            return started + MINUTE
        self._uid = reading["cluster"]["uid"] or self._uid or self._vault.uid()
        if key or self._copy:
            return self._enroll(started, reading, key)
        return self._push(started, reading)

    def _key(self):
        """The enrollment key, read each time: a person may correct it. Not when
        it is for another server, and _Moved once that lasts."""
        path, url = self.settings.key_file, self.settings.url
        directory = os.path.dirname(path)

        def read(version):
            try:
                key = read_file(os.path.join(version, os.path.basename(path)))
                return key, read_address(version)
            except (OSError, ValueError) as e:
                raise VaultError(
                    f"Cannot read the enrollment key in {path} ({type(e).__name__})"
                ) from None

        key, beside = of_one_version(directory, read)
        if not may_go(beside, url):
            now = self._clock.monotonic()
            if self._moved_since is None:
                self._moved_since = now
            why = (
                f"The enrollment key is for {shown(beside)}, and this process "
                f"reports to {url}"
            )
            if now - self._moved_since < MOVED_SECONDS:
                raise Elsewhere(f"{why}: not enrolling")
            raise _Moved(
                f"{why}: ending, for Kubernetes to start it again with the address "
                "that is beside the key"
            )
        self._moved_since = None
        if not _KEY.fullmatch(key):
            raise VaultError(f"What {path} holds is not an enrollment key")
        return key

    def _read(self):
        """The reading; None when read() failed, which is a defect of ours and
        says nothing of the cluster."""
        deadline = self._clock.monotonic() + READING_SECONDS
        try:
            reading = self._bounded(
                "The reading",
                lambda: self._reader(deadline),
                READING_SECONDS + READING_GRACE,
            )
        except _Stuck as e:
            self._say("reading", f"{e}: this push says that nothing was read")
            return _unread(_utc(self._clock.time()))
        except Exception as e:
            self._say("defect", failure("The reading failed: nothing is pushed", e))
            return None
        self._fine("reading")
        now = self._clock.monotonic()
        first, _last = self._starved or (now, now)
        self._starved = (first, now) if self._no_thread() else None
        return reading

    def _watch_left_behind(self):
        """Count what read() left behind among the workers, from now on."""
        worker = self._left_behind()
        watched, _since = self._workers.get(API_CALL, (None, None))
        if worker is not None and worker is not watched:
            self._workers[API_CALL] = (worker, self._clock.monotonic())

    def _agent(self):
        return {
            "version": VERSION,
            "chart_version": self.settings.chart_version,
            "run_id": self._run_id,
            "node": self.settings.node,
        }

    def _ask(self, started, call, credential, body):
        """The Order of our server's answer. Without an answer: next minute."""
        self._look()
        if call == "enroll" and credential != self._secret:
            self._key()  # the address beside it may be another one since
        self._fine("secret")
        left = started + MINUTE - 1 - CALL_GRACE - self._clock.monotonic()
        seconds = max(CALL_SECONDS_MIN, min(CALL_SECONDS_MAX, left))
        url, tls = self.settings.url, self.settings.tls
        # The answer as it is before its body: a status keeps its rule when the
        # body stops in the middle and the worker outlives its time.
        arrived = []
        lost = None
        self._sent, self._refused = credential, False
        try:
            # One that outlives its time can still be sent later: its `seq` is
            # then behind what the server has, which stores nothing of it.
            answer = self._bounded(
                "The call to Fivenines",
                lambda: door.post(
                    url, call, credential, body, seconds, tls, arrived.append
                ),
                seconds + CALL_GRACE,
            )
        except (NoAnswer, _Stuck) as e:
            answer, lost = arrived[0] if arrived else None, str(e)
        if answer is None:
            order = door.Order(MINUTE, f"No answer from {url}: {lost}")
        else:
            # A copy enrolls with the original's secret: that 401 refuses the
            # secret, not the key, and is handled as one to a push.
            with_secret = credential == self._secret and answer.http_status == 401
            order = door.order("collect" if with_secret else call, answer, credential)
            self._refused = order.refused
            if with_secret:
                self._copy = False
                self._spent.add(credential)
            # Which of two secrets serves is the server's own word, both ways.
            known = door.knows_secret(answer)
            if known:
                self._spent.discard(credential)
                self._set_aside = None
            elif known is False and self._set_aside is not None:
                order = self._take_back()
        if order.secret is None:
            self._say("server", order.text, order.level)
        return order

    def _look(self):
        """Elsewhere when the mounted Secret says that nothing may be sent. Not
        when it cannot be read: a secret already known serves without it."""
        try:
            self._vault.read()
        except Elsewhere:
            raise
        except VaultError:
            pass

    def _take_back(self):
        """The secret found in the Secret is refused: the one the server gave
        is written over it at once, since it is in this process alone, and
        tried again, once."""
        self._take(self._set_aside)
        self._set_aside, self._unsaved = None, True
        self._save()
        return door.Order(
            MINUTE,
            "The secret found in the Secret is refused: going back to the one "
            "the server gave this agent",
            "warn",
        )

    def _due(self, started, order):
        now = self._clock.monotonic()
        # An order to wait counts from this turn's start, on the grid; the
        # server's Retry-After from its answer.
        due = started + order.wait
        return max(due, now + order.retry_after) if order.retry_after else due

    def _push(self, started, reading):
        if self._uid is None:
            self._say(
                "cluster",
                "Cannot tell which cluster this is: "
                + _unreadable(KUBE_SYSTEM, reading["cluster"]["uid_error"], "get"),
            )
            return started + MINUTE
        self._fine("cluster")
        self._seq += 1
        cluster = reading["cluster"]
        body = {
            "contract": 1,
            # A machine suspended since the reading sends it once, dated of its
            # return: the clock of the waits stopped with it. The next minute
            # corrects it.
            "sent_at": _utc(self._clock.time()),
            "agent": {**self._agent(), "seq": self._seq},
            "cluster": {
                "uid": self._uid,
                "git_version": cluster["git_version"],
                "api_cert_not_after": cluster["api_cert_not_after"],
                "api": cluster["api"],
            },
            **{name: reading[name] for name in SECTIONS if name in reading},
        }
        order = self._ask(started, "collect", self._secret, body)
        self._copy = order.copy
        return self._due(started, order)

    # Enrolling

    def _enroll(self, started, reading, key):
        """Enroll with the key, or as a copy with the secret."""
        body, missing = self._introduction(reading)
        if missing:
            self._say("cluster", f"Not enrolling: {missing}")
            return started + MINUTE
        if self._unsaved:
            return started + MINUTE  # _save said why
        # An enrollment whose answer cannot be kept would lock the cluster out
        # of itself, so the write is proven first.
        now = body["sent_at"]
        held = self._patch(lambda: self._vault.try_write(now, PATCH_SECONDS))
        if held is _FAILED:
            return started + MINUTE
        if held and held != self._secret and held not in self._spent:
            self._say(
                "secret", "The Secret already holds a secret: not enrolling", "info"
            )
            self._take(held)
            return self._push(started, reading)
        if key is None:
            body["reason"] = "copy"
        order = self._ask(started, "enroll", key or self._secret, body)
        if order.secret is None:
            return self._due(started, order)
        # A stdout that nobody reads would block here, and the answer be lost.
        with self._logged_after():
            self._take(order.secret)
            self._set_aside, self._unsaved = None, True
            try:
                found = self._save()
            finally:
                self._say("server", order.text, order.level)
            # Another secret was found: until the server says which one works,
            # the one it gave is in this process alone.
            if found:
                return self._push(started, reading)
        return self._push(started, reading) if order.push else self._due(started, order)

    def _introduction(self, reading):
        """(the body of an enroll, None), or (None, what is missing for it)."""
        cluster, nodes = reading["cluster"], reading.get("nodes")
        if cluster["uid"] is None:
            return None, _unreadable(KUBE_SYSTEM, cluster["uid_error"], "get")
        if not nodes or nodes["items"] is None:
            error = nodes["error"] if nodes else "not read"
            return None, _unreadable("the nodes", error, "get and list")
        if not nodes["items"]:
            return None, "the cluster lists no node"
        node = self.settings.node
        rows = sorted(
            nodes["items"],
            key=lambda row: (row["name"] != node, row["created_at"] or "unknown"),
        )
        total = max(nodes["total"], len(rows))
        name = self.settings.cluster_name or (
            rows[0]["name"] if total == 1 else _described(cluster["git_version"], total)
        )
        return {
            "contract": 1,
            "sent_at": _utc(self._clock.time()),
            "agent": self._agent(),
            "cluster": {
                "uid": cluster["uid"],
                "name": name,
                "git_version": cluster["git_version"],
            },
            "nodes_total": total,
            "nodes": [
                {field: row[field] for field in NODE_FIELDS if field in row}
                for row in rows[:MAX_NODES]
            ],
        }, None

    def _patch(self, call):
        """What a write of the Secret returns, _FAILED once it is said why;
        Elsewhere when its answer says so. That holds when the next ones fail,
        for as long as the mounted file can be behind it, and no longer."""
        try:
            result = self._bounded(
                "The write of the Secret", call, PATCH_SECONDS + CALL_GRACE
            )
            self._fine("write")
            self._told = None
            return result
        except Elsewhere as e:
            self._told = (e, self._clock.monotonic())
            raise
        except (VaultError, _Stuck) as e:
            why = str(e)
        except Exception as e:  # out of threads: the secret in memory must live
            why = failure("The write of the Secret failed", e)
        self._say("write", why)
        if self._told and self._clock.monotonic() - self._told[1] < MOVED_SECONDS:
            raise self._told[0]
        return _FAILED

    def _save(self):
        """Write the secret the server gave, again each turn until it is kept:
        the agent goes on with the one in memory meanwhile, refused or not. True
        when the Secret held another one, which is used instead."""
        if not self._unsaved:
            return False
        secret, uid, spent = self._secret, self._uid, frozenset(self._spent)
        now = _utc(self._clock.time())
        held = self._patch(
            lambda: self._vault.save(secret, uid, spent, now, PATCH_SECONDS)
        )
        if held is _FAILED:
            return False
        if held is not None:
            self._take_other(held)
            self._set_aside = None if secret in spent else secret
            return True
        self._unsaved = False
        self._say("secret", "The cluster's secret is kept in its Secret", "info")
        return False


# What _patch returns for a write that failed: None is a success.
_FAILED = object()
