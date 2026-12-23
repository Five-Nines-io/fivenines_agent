"""Run checks on a schedule, off the collection loop.

A CheckScheduler holds everything on the instance: the threads, what is due,
what waits, what is running and what finished. Nothing here knows what a check
does: a Check carries the function to call.

Each tick:

    scheduler.begin(checks, tick_started)   # hands the due checks to threads
    ...                                     # the other collectors run
    scheduler.finished(until, stopped)      # what ended since the last call

Due is judged on tick starts, as the SNMP poller does: a check never run is
due at once, and so is one whose version changed; the longest waiting goes
first. A check still waiting or running when it is due again is not started
twice: that turn is reported over_budget.

A name is resolved in a lane of its own, before its check takes one of the
threads that run checks: getaddrinfo has no timeout, and a dead resolver must
not hold back the checks that need none. No answer RESOLVE_TIMEOUT after the
lookup started is dns_failed; the late answer is dropped, and the stuck lookup
keeps its thread until the system gives up.

What breaks on this machine (no thread, no memory, no file descriptor) is
agent_error, never a word about the target.
"""

import errno
import math
import socket
import threading
import time
import uuid
from collections import deque
from contextlib import suppress
from typing import Any, Callable, NamedTuple, Optional

from fivenines_agent.check_address import ip_literal
from fivenines_agent.debug import log

RUN_THREADS = 25
LOOKUP_THREADS = 10
RESOLVE_TIMEOUT = 5

# Why a check has no result of its own.
OVER_BUDGET = "over_budget"
DNS_FAILED = "dns_failed"
AGENT_ERROR = "agent_error"

# The longest finished() sleeps before it asks `stopped` again: a shutdown
# must not wait for a slow target.
_STOP_POLL = 0.25
# A trouble that lasts is an error line this often, a debug one in between: at
# every turn of every check it would fill the journal.
_SAY_AGAIN = 3600
# The answers of getaddrinfo that speak of the name or of its DNS servers: no
# such name, no address (-5 on Linux, 11004 on Windows), try again, failed.
# Any other (EAI_MEMORY...) is this machine's trouble.
_NAME_ERRORS = (socket.EAI_NONAME, -5, 11004, socket.EAI_AGAIN, socket.EAI_FAIL)
# And the errors of the socket it asks a server through, which it passes on.
_SERVER_ERRORS = (
    errno.ECONNREFUSED,
    errno.ETIMEDOUT,
    errno.EHOSTUNREACH,
    errno.ENETUNREACH,
)


class Check(NamedTuple):
    """`id` and `version` are the server's words, returned as they came.
    `run` is called with the IP address of `host`; with `refused` set, nothing
    runs, what was running or waiting included, and the check answers that at
    each of its turns."""

    id: str
    version: str
    interval: float
    host: str = ""
    run: Optional[Callable[[str], Any]] = None
    refused: Optional[str] = None


class Finished(NamedTuple):
    """One turn of a check that ended. `result` is what Check.run returned,
    None when `error` says why there is none. `started` and `ended` are
    time.monotonic(); `run` is new for each turn."""

    check: Check
    run: str
    started: float
    ended: float
    result: Any = None
    error: Optional[str] = None

    def offset_ms(self, tick_started):
        """The end of the check, in ms from the start of the tick whose
        payload carries it: negative when it ended before that tick."""
        return round((self.ended - tick_started) * 1000)


class _Job:
    """One turn being run."""

    def __init__(self, check):
        self.check = check
        self.run_id = str(uuid.uuid4())
        # None for a name, until it is resolved.
        self.address = None if ip_literal(check.host) is None else check.host
        self.started = None
        # When its lookup started, while it is not answered.
        self.resolving_since = None
        # Ended, or not wanted any more: nothing it does later counts.
        self.over = False


class _Lane:
    """What waits for one of `size` threads, oldest first, and how many of
    them there are.

    Not an executor: its submit() queues the work before it starts a thread,
    so a check whose thread could not start stays queued, may still run, and
    nothing can take it, or a check the config dropped, out of the queue.
    Here a check waits in `waiting`, which holds the ones still wanted only,
    and the threads end once nothing waits."""

    def __init__(self, name, size, work):
        self.name = name
        self.size = size
        self.work = work
        self.waiting = deque()
        self.threads = 0


class _Slot:
    """What is remembered of a check between ticks."""

    def __init__(self, version):
        self.version = version
        # The tick start of its last turn, None before the first.
        self.last_turn = None
        self.job = None

    def busy(self):
        return self.job is not None and not self.job.over


def resolve(name):
    """The first address the system gives for `name`."""
    return str(socket.getaddrinfo(name, None, type=socket.SOCK_STREAM)[0][4][0])


def _name_failed(e):
    """Whether a lookup's error is about the name or its DNS servers."""
    if isinstance(e, socket.gaierror):
        return e.errno in _NAME_ERRORS
    return e.errno in _SERVER_ERRORS


class CheckScheduler:
    def __init__(self, run_threads=RUN_THREADS, lookup_threads=LOOKUP_THREADS):
        self._runs = _Lane("check", run_threads, self._run)
        self._lookups = _Lane("check-lookup", lookup_threads, self._look_up)
        # Guards everything here, the lanes included; notified when a check
        # ends.
        self._changed = threading.Condition()
        self._slots = {}
        self._finished = []
        # What was last logged as an error, and when.
        self._said = {}

    def begin(self, checks, tick_started):
        """Start every check of `checks` that is due at `tick_started`. A
        check that is no longer in the list is forgotten: back later, it runs
        at once. The ids must be distinct."""
        due = []
        with self._changed:
            self._expire_lookups()
            slots = {}
            for position, check in enumerate(checks):
                slot = self._slots.get(check.id)
                if slot is None or slot.version != check.version:
                    slot = _Slot(check.version)
                slots[check.id] = slot
                due_since = tick_started
                if slot.last_turn is not None:
                    if tick_started - slot.last_turn < check.interval:
                        continue
                    due_since = slot.last_turn + check.interval
                due.append((due_since, position, check, slot))
            for check_id, slot in self._slots.items():
                if slots.get(check_id) is not slot and slot.job is not None:
                    slot.job.over = True
            self._slots = slots
            for check in checks:
                slot = slots[check.id]
                if check.refused is not None and slot.busy():
                    slot.job.over = True
            for lane in (self._lookups, self._runs):
                lane.waiting = deque(job for job in lane.waiting if not job.over)
            # The position settles equal waits, so two checks are never
            # compared with each other.
            for _due_since, _position, check, slot in sorted(due):
                slot.last_turn = tick_started
                if slot.busy():
                    self._answer(check, tick_started, OVER_BUDGET)
                elif check.refused is not None:
                    self._answer(check, tick_started, check.refused)
                else:
                    job = _Job(check)
                    lane = self._lookups if job.address is None else self._runs
                    lane.waiting.append(job)
                    slot.job = job
            # Whatever broke in an earlier tick, what still waits gets its
            # threads here.
            self._staff(self._lookups)
            self._staff(self._runs)

    def forget(self):
        """No check any more: drop what waits, what runs and what finished."""
        self.begin([], 0)
        with self._changed:
            self._finished = []

    def finished(self, until, stopped=lambda: False):
        """What ended since the last call, oldest first. Waits for the checks
        still running until time.monotonic() reads `until` at the latest, or
        `stopped()` is true."""
        with self._changed:
            while True:
                self._expire_lookups()
                now = time.monotonic()
                if now >= until or stopped() or not self._any_busy():
                    break
                wake = min(until, now + _STOP_POLL, self._next_expiry())
                self._changed.wait(max(wake - now, 0))
            finished, self._finished = self._finished, []
        return finished

    # Below, with the lock held.

    def _any_busy(self):
        return any(slot.busy() for slot in self._slots.values())

    def _answer(self, check, now, error):
        self._finished.append(Finished(check, str(uuid.uuid4()), now, now, error=error))

    def _end(self, job, ended, result=None, error=None):
        if job.over:
            return
        job.over = True
        started = ended if job.started is None else job.started
        self._finished.append(
            Finished(job.check, job.run_id, started, ended, result, error)
        )
        self._changed.notify_all()

    def _lookups_running(self):
        for slot in self._slots.values():
            if slot.busy() and slot.job.resolving_since is not None:
                yield slot.job, slot.job.resolving_since + RESOLVE_TIMEOUT

    def _next_expiry(self):
        return min((end for _job, end in self._lookups_running()), default=math.inf)

    def _expire_lookups(self):
        # No timer: whoever reads the state first ends the lookups that had
        # their time, at the moment it ran out.
        now = time.monotonic()
        for job, end in list(self._lookups_running()):
            if now >= end:
                self._end(job, end, error=DNS_FAILED)

    def _say(self, what, e):
        """Log it, or not at all: without memory, this raises too."""
        with suppress(Exception):
            # Never the message, which can quote the target.
            code = getattr(e, "errno", None)
            name = errno.errorcode.get(code, code)
            line = f"Checks: {what}: {type(e).__name__} {name}"
            now = time.monotonic()
            again = now - self._said.get(line, -math.inf) >= _SAY_AGAIN
            if again:
                self._said[line] = now
            log(line, "error" if again else "debug")

    def _staff(self, lane):
        """Start threads for what waits in `lane`, up to its size."""
        try:
            for _ in range(min(len(lane.waiting), lane.size - lane.threads)):
                threading.Thread(
                    target=self._work, args=(lane,), name=lane.name, daemon=True
                ).start()
                lane.threads += 1
        except Exception as e:
            # No thread or no memory left on the host. The threads already
            # there take what waits; without any, nobody would.
            while lane.waiting and not lane.threads:
                self._end(lane.waiting.popleft(), time.monotonic(), error=AGENT_ERROR)
            self._say("no thread to run a check", e)

    def _next(self, lane):
        """The job a thread of `lane` takes; one must wait."""
        now = time.monotonic()
        job = lane.waiting.popleft()
        if job.started is None:
            job.started = now
        if job.address is None:
            job.resolving_since = now
        return job

    # Below, on the lanes' threads.

    def _work(self, lane):
        counted = True
        try:
            while True:
                with self._changed:
                    if not lane.waiting:
                        # With the lock still held: whoever queues a check
                        # after this must not count on this thread.
                        lane.threads -= 1
                        counted = False
                        return
                    job = self._next(lane)
                self._do(lane, job)
        finally:
            # Whatever ended it, a thread that is gone is not counted: enough
            # of them would leave no room for one that works.
            if counted:
                with self._changed:
                    lane.threads -= 1

    def _do(self, lane, job):
        try:
            lane.work(job)
        except BaseException as e:
            with self._changed:
                # First, so that nothing below leaves the check busy for ever.
                self._end(job, time.monotonic(), error=AGENT_ERROR)
                self._say(f"a {lane.name} broke", e)

    def _look_up(self, job):
        address = None
        try:
            address = resolve(job.check.host)
        except OSError as e:
            if not _name_failed(e):
                raise
        with self._changed:
            self._expire_lookups()
            if address is None:
                self._end(job, time.monotonic(), error=DNS_FAILED)
            if job.over:
                return
            job.resolving_since = None
            job.address = address
            self._runs.waiting.append(job)
            self._staff(self._runs)

    def _run(self, job):
        result = job.check.run(job.address)
        ended = time.monotonic()
        with self._changed:
            self._end(job, ended, result)
