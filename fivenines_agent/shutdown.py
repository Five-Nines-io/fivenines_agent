"""Bound how long the agent takes to exit once it has decided to (#284, #287).

Agent._cleanup stops the worker threads and waits for them, then exits with
the loop's exit code (1 after an unexpected error, #272). Two things could
keep that exit from happening:

- a wait with no bound. The synchronizer was joined without one, so a send
  stuck in res.read() (a response that trickles in: the socket timeout is per
  read, not per response) held the process up, alive and sending nothing,
  with no exit code for a supervisor to act on;
- a non-daemon thread. The interpreter joins every one of them, without a
  timeout, after sys.exit(): a bounded join of a non-daemon thread bounds
  nothing. So does an atexit handler such as concurrent.futures' join of its
  pool threads (one stuck on a child in uninterruptible sleep never ends).

So every worker thread the agent starts is a daemon (Synchronizer,
QueueUploader and its subclasses, AptStateWorker), the workers share ONE join
deadline (JOIN_TIMEOUT) instead of a timeout each, and arm_exit_deadline()
ends the process with os._exit() if it has not exited EXIT_TIMEOUT seconds
after the shutdown started, whatever still runs; a shutdown that abandoned a
worker exits at once (exit_now). Both bounds count from the start of the
shutdown, once the collection loop has seen the stop request (a stop during
the start-up config fetch waits for it first, #443), and fit under WinSW's
stoptimeout (10s, windows/winsw/fivenines-agent.xml) and systemd's default
stop timeout (90s), not under OpenRC's default stop schedule (SIGTERM, then
5s; fivenines-agent.openrc sets no retry, #446).

What an abandoned worker loses: the payload or upload in flight, never a
state file -- every one is written through state_file.replace_file, so a
write cut short leaves the previous file whole. The synchronizer's in-flight
/collect payload is lost like the queued ones _cleanup clears; a log bundle
or an image inventory is not marked uploaded or done, so the next agent
captures or extracts it again (and the server may receive it twice).
"""

import contextlib
import os
import sys
import threading
import time

from fivenines_agent.debug import log

# Seconds the worker threads, together, get to finish what they are doing.
JOIN_TIMEOUT = 6

# Seconds from the start of the shutdown after which the process exits,
# whatever still runs (the joins, MQTT's teardown, the interpreter's own exit).
EXIT_TIMEOUT = 9


def join_all(threads, timeout=JOIN_TIMEOUT):
    """Join each thread (None skipped) within one deadline shared by all of
    them; return those still alive, in order."""
    deadline = time.monotonic() + timeout
    alive = []
    for thread in threads:
        if thread is None:
            continue
        thread.join(max(0.0, deadline - time.monotonic()))
        if thread.is_alive():
            alive.append(thread)
    return alive


def arm_exit_deadline(exit_code, timeout=EXIT_TIMEOUT):
    """Exit with exit_code in `timeout` seconds unless the process has
    exited by then. The timer is a daemon thread: it keeps running while the
    interpreter waits for its non-daemon threads and atexit handlers, and
    dies with the process on a normal exit."""
    timer = threading.Timer(timeout, _deadline_passed, args=(exit_code, timeout))
    timer.name = "exit-deadline"
    timer.daemon = True
    timer.start()
    return timer


def exit_now(exit_code):
    """End the process with exit_code at once: stdio flushed, no thread
    joined, no atexit handler run.

    For a shutdown that abandoned a worker: the interpreter's own exit would
    finalize beside it, and a daemon thread caught holding stdout's lock then
    makes CPython abort ("could not acquire lock ... possibly due to daemon
    threads"), a SIGABRT instead of the exit code. A flush blocked on a stdout
    nobody reads is still cut by the exit deadline -- unless its own log line
    blocks on the same stdout, which only the service manager's stop timeout
    ends."""
    for stream in (sys.stdout, sys.stderr):
        with contextlib.suppress(Exception):  # nothing left to report it to
            stream.flush()
    os._exit(exit_code)


def _deadline_passed(exit_code, timeout):
    log(
        f"Shutdown not finished after {timeout}s; exiting with code {exit_code}",
        "error",
    )
    exit_now(exit_code)
