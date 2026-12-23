"""Run checks on a schedule, off the collection loop.

A CheckScheduler holds everything on the instance: the threads, what is due,
what is running and what finished. Nothing here knows what a check does: a
Check carries the function to call.

Each tick:

    scheduler.begin(checks, tick_started)   # hands the due checks to threads
    ...                                     # the other collectors run
    scheduler.finished(until, stopped)      # what ended since the last call

Due is judged on tick starts, as the SNMP poller does: a check never run is
due at once, and so is one whose version changed; the longest waiting goes
first. A check still waiting or running when it is due again is not started
twice: that turn is reported over_budget.

A name is resolved in a pool of its own, before its check takes one of the
threads that run checks: getaddrinfo has no timeout, and a dead resolver must
not hold back the checks that need none. No answer RESOLVE_TIMEOUT after the
lookup started is dns_failed; the late answer is dropped, and the stuck lookup
keeps its thread until the system gives up.
"""

import errno
import math
import socket
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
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
# getaddrinfo failures that are this process's, not the name's.
_OUT_OF_RESOURCES = (errno.EMFILE, errno.ENFILE, errno.ENOMEM)


class Check(NamedTuple):
    """`id` and `version` are the server's words, returned as they came.
    `run` is called with the IP address of `host`; with `refused` set, nothing
    runs and the check answers that at each of its turns."""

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
        self.started = None
        # When its lookup started, while it is not answered.
        self.resolving_since = None
        # Ended, or not wanted any more: nothing it does later counts.
        self.over = False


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


class CheckScheduler:
    def __init__(self):
        # Threads start with the first check that needs one: a host with no
        # check has none.
        self._runs = ThreadPoolExecutor(RUN_THREADS, "check")
        self._lookups = ThreadPoolExecutor(LOOKUP_THREADS, "check-lookup")
        # Guards everything below; notified when a check ends.
        self._changed = threading.Condition()
        self._slots = {}
        self._finished = []

    def begin(self, checks, tick_started):
        """Start every check of `checks` that is due at `tick_started`. A
        check that is no longer in the list is forgotten: back later, it runs
        at once. The ids must be distinct."""
        due = []
        jobs = []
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
            # The position settles equal waits, so two checks are never
            # compared with each other.
            for _due_since, _position, check, slot in sorted(due):
                slot.last_turn = tick_started
                if slot.busy():
                    self._answer(check, tick_started, OVER_BUDGET)
                elif check.refused is not None:
                    self._answer(check, tick_started, check.refused)
                else:
                    slot.job = _Job(check)
                    jobs.append(slot.job)
        for job in jobs:
            if ip_literal(job.check.host) is None:
                self._submit(job, self._lookups, self._look_up, job)
            else:
                self._submit(job, self._runs, self._run, job, job.check.host)

    def forget(self):
        """No check any more: drop what is running and what finished."""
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

    def close(self):
        """Give the idle threads back (the agent itself exits through
        os._exit and needs no such thing)."""
        self.forget()
        self._runs.shutdown(wait=False, cancel_futures=True)
        self._lookups.shutdown(wait=False, cancel_futures=True)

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

    # Below, on the pools' threads (and _submit on the caller's).

    def _submit(self, job, pool, fn, *args):
        try:
            pool.submit(fn, *args)
        except RuntimeError as e:
            # No thread left on the host. submit() queues its work before it
            # starts a thread: ending the job here keeps a later thread from
            # running it.
            log(f"Checks: no thread to run a check: {type(e).__name__}", "error")
            self._fail(job, AGENT_ERROR)

    def _fail(self, job, error):
        with self._changed:
            self._end(job, time.monotonic(), error=error)

    def _look_up(self, job):
        with self._changed:
            if job.over:
                return
            job.started = job.resolving_since = time.monotonic()
        address = error = None
        try:
            address = resolve(job.check.host)
        except Exception as e:
            error = DNS_FAILED
            if not isinstance(e, OSError) or e.errno in _OUT_OF_RESOURCES:
                # The type alone: the message can quote the name.
                log(f"Checks: a lookup broke: {type(e).__name__}", "error")
                error = AGENT_ERROR
        with self._changed:
            self._expire_lookups()
            if job.over:
                return
            job.resolving_since = None
        if error is not None:
            self._fail(job, error)
        else:
            self._submit(job, self._runs, self._run, job, address)

    def _run(self, job, address):
        with self._changed:
            if job.over:
                return
            if job.started is None:
                job.started = time.monotonic()
        result = error = None
        try:
            result = job.check.run(address)
        except Exception as e:
            log(f"Checks: a check broke: {type(e).__name__}", "error")
            error = AGENT_ERROR
        ended = time.monotonic()
        with self._changed:
            self._end(job, ended, result, error)
