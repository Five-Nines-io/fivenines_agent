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
after the shutdown started, whatever still runs; every
shutdown ends with os._exit() too (exit_now), never the interpreter's own exit
beside the daemon threads still running. Both bounds count from the start of the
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
captures or extracts it again (and the server may receive it twice). One
more window, as narrow as the one a crash or a SIGKILL already had: a
per-host token the server sent in the answer the synchronizer was reading is
not on disk yet, so the next agent starts with the TOKEN it had.

What the exit itself leaves (os._exit runs no cleanup): a child process a
worker was waiting on is not killed (systemd's stop ends the unit's whole
cgroup; elsewhere it runs on, mostly to a broken pipe), and a temporary
directory a worker made (dnf5's state directory) stays in /tmp, as when the
interpreter killed a daemon thread at its exit.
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
# whatever still runs (the joins, MQTT's teardown, the final flush).
EXIT_TIMEOUT = 8

# Seconds the deadline gives its own log line before it exits anyway: a stdout
# nobody reads (a stalled journald, a full pipe) must not hold the exit.
LAST_LINE_TIMEOUT = 1


def join_all(threads, timeout=None):
    """Join each thread (None skipped) within one deadline shared by all of
    them (JOIN_TIMEOUT unless given); return those still alive, in order."""
    if timeout is None:
        timeout = JOIN_TIMEOUT
    deadline = time.monotonic() + timeout
    alive = []
    for thread in threads:
        if thread is None:
            continue
        thread.join(max(0.0, deadline - time.monotonic()))
        if thread.is_alive():
            alive.append(thread)
    return alive


# The deadline armed, if any: a process has one shutdown, so a second call
# (Agent.run's error path arms it before its lines, then _cleanup) keeps it.
_armed = None


def arm_exit_deadline(exit_code, timeout=None):
    """Exit with exit_code in `timeout` seconds (EXIT_TIMEOUT unless given)
    unless the process has exited by then; return the timer, or None when no
    thread could be started for it (a pids limit, memory exhausted). The timer
    is a daemon thread: it keeps running while the rest of the shutdown waits,
    and dies with the process on a normal exit. Once armed, a later call
    returns the same timer: the first call's code and time stand."""
    global _armed
    if _armed is not None:
        return _armed
    if timeout is None:
        timeout = EXIT_TIMEOUT
    timer = threading.Timer(timeout, _deadline_passed, args=(exit_code, timeout))
    timer.name = "exit-deadline"
    timer.daemon = True
    try:
        timer.start()
    except RuntimeError as e:
        log(f"Shutdown has no exit deadline: {e}", "error")
        return None
    _armed = timer
    return timer


def exit_now(exit_code):
    """End the process with exit_code at once: stdio flushed, no thread
    joined, no atexit handler run.

    Agent._cleanup ends with it: the interpreter's own exit would finalize
    beside every daemon thread still running (an abandoned worker, a
    call_bounded worker left on a stuck command, a driver's monitor thread),
    and one caught holding stdout's lock then makes CPython abort ("could not
    acquire lock ... possibly due to daemon threads"), a SIGABRT instead of the
    exit code; and it would run the atexit handlers, such as concurrent.futures'
    unbounded join of its pool threads. A flush blocked on a stdout nobody
    reads is cut by the exit deadline."""
    _flush_stdio()
    os._exit(exit_code)


def _flush_stdio():
    for stream in (sys.stdout, sys.stderr):
        with contextlib.suppress(Exception):  # nothing left to report it to
            stream.flush()


def _deadline_passed(exit_code, timeout):
    # The line and the flush run on a thread of their own, waited for at most
    # LAST_LINE_TIMEOUT: a write blocked on stdout (its lock held by a thread
    # stuck in a write, or a pipe nobody reads) must not hold this exit.
    with contextlib.suppress(Exception):  # no thread: exit without the line
        last_line = threading.Thread(
            target=_last_line,
            args=(exit_code, timeout),
            name="exit-deadline-log",
            daemon=True,
        )
        last_line.start()
        last_line.join(LAST_LINE_TIMEOUT)
    os._exit(exit_code)


def _last_line(exit_code, timeout):
    log(
        f"Shutdown not finished after {timeout}s; exiting with code {exit_code}",
        "error",
    )
    _flush_stdio()
