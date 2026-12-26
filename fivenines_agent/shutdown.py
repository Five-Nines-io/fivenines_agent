"""Bound how long the agent takes to exit once it is asked to, or has decided
to (#284, #287, #443).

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
shutdown, once the collection loop has seen the stop request.

Before that the loop finishes its round, and begins no other once it has seen
the stop, nor an update; a request that the last config received does not ask
for is gone (agent_update.py). The backlog is dropped then, but the round's own
payload is not: a sender still busy with an earlier one gives it one attempt if
it comes free within JOIN_TIMEOUT and before the stop's own limit. watch_stop()
bounds the whole: the process ends within STOP_TIMEOUT seconds of the signal,
even with a loop that never comes back from a call and whatever is left of the
two bounds above. The last of these seconds (LAST_LINE_TIMEOUT) is for the line
that says so: a round that needs more than the 44 before it is lost. Once the
thread that watches runs, the limit fails to hold in four cases. In the first
three, unless the main thread comes back and stops by itself, the service
manager's kill ends the agent, as before:

- a call into C that never gives the interpreter back holds every thread here,
  this limit's too. (Up to Python 3.11.5 subprocess was such a call: it held the
  interpreter until the child's exec, for ever on a dead filesystem. The
  binaries are built with a later one, 3.11.18 in the glibc builds.)
- the signal's number is lost when the pipe it is written to is full, or read
  late behind the others: either takes thousands of SIGHUP nobody has read yet.
  Its handler alone can tell of the stop then: the limit counts from the moment
  the handler can run, which is never when the main thread is in a call that
  does not end.
- the thread finds no memory at all to read the stop's number or set the flag.
  It tries again every tenth of a second, and the limit counts from the moment
  it can. Once the thread has set the flag, or seen it set, it needs none:
  without any, the process ends all the same.
- a thread held in the kernel (a disk that does not answer): os._exit() begins
  the exit, and the process goes once the kernel gives that thread back. Not
  even a kill ends it before, and it keeps agent.lock meanwhile.

The limit fits under what each service manager waits before it kills:

- systemd: 60s (TimeoutStopSec in fivenines-agent.service). Its default is
  90s, 45s on Fedora, and an administrator's to change;
- OpenRC: 60s (retry in fivenines-agent.openrc). With its default schedule, 5s,
  its supervisor went away and left the agent running (#446);
- a user installation's updater and installers: 60s (USER_STOP_WAIT). Its move
  to a system installation (--from-user) kills after about 10s;
- WinSW: 10s, and the service gets no signal at all, so nothing here runs
  (windows/winsw/fivenines-agent.xml).

What an abandoned worker loses: the payload or upload in flight, never a state
file -- every one is written through state_file.replace_file, so a write cut
short leaves the previous file whole. The synchronizer's in-flight /collect
payload is lost, and the last round's behind it; a log bundle or an image
inventory is not marked uploaded or done, so the next agent captures or
extracts it again (and the server may receive it twice). After a stop, the answer
that can enroll this host is waited for, within the limit above: the server
creates the host, then gives its token in that one answer. A token in an answer
still being read when the process ends is not on disk, so the next agent starts
with the TOKEN it had: a window a crash or a SIGKILL already had.

What the exit itself leaves (os._exit runs no cleanup): a child process a
worker was waiting on is not killed (systemd's stop ends the unit's whole
cgroup; elsewhere it runs on, mostly to a broken pipe), and a temporary
directory a worker made (dnf5's state directory) stays in /tmp, as when the
interpreter killed a daemon thread at its exit.
"""

import _thread
import contextlib
import os
import signal
import sys
import threading
import time

from fivenines_agent.debug import log

# Seconds the worker threads, together, get to finish what they are doing.
JOIN_TIMEOUT = 6

# Seconds from the start of the shutdown after which the process exits,
# whatever still runs (the joins, MQTT's teardown, the final flush);
# LAST_LINE_TIMEOUT more when nobody reads its stdout.
EXIT_TIMEOUT = 8

# Seconds from the signal that asks for the stop within which the process
# exits, whatever still runs, a round of the collection loop included. The last
# LAST_LINE_TIMEOUT of them are for its own log line: what runs is cut before.
STOP_TIMEOUT = 45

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

# The code of that shutdown (decide), which STOP_TIMEOUT ends the process with
# too: a stop's 0 as long as none was decided. So a stop asked while a start
# fails for want of its TOKEN file (sys.exit(2), no shutdown) can end with 0.
_decided = None

# The end of watch_stop's pipe that the handlers write to, once it watches.
_waker = None


def watch_stop(stop):
    """Start the thread that sees SIGTERM and SIGINT while the main thread is in
    a call: it calls stop.set(), then ends the process within STOP_TIMEOUT seconds
    of the signal. False, with a log line, when it cannot start (no descriptor or
    thread left): the handlers alone then stop the agent, as they always did.

    Python runs a handler on the main thread, between two of its instructions:
    not before a call into the system ends. But the interpreter writes the
    signal's number to this pipe at once. The process has one such descriptor
    (signal.set_wakeup_fd), so nothing else in the agent may set it, and it
    gets the number of every signal that has a handler, SIGHUP's too.

    A child shares the pipe between its fork and its exec. subprocess blocks
    every signal there on Linux, where it uses vfork, so none of the child's own
    can read as a stop of the agent. It uses a plain fork, and blocks nothing,
    when it is given preexec_fn, user, group or extra_groups: the agent never
    passes one.

    A number that finds the pipe full is lost, a stop's behind thousands of
    SIGHUP's too. The limit then counts from the moment the stop's handler can
    run, which sets the flag and calls wake_watch(). Until then, for ever when
    the main thread is in a call that does not end, the service manager's kill
    is what ends the agent."""
    global _waker
    try:
        reader, writer = os.pipe()
    except Exception as e:
        return _no_watch(e)
    try:
        waker = None
        if hasattr(os, "set_blocking"):  # not on Windows before Python 3.12
            os.set_blocking(writer, False)
            waker = writer
        signal.set_wakeup_fd(writer, warn_on_full_buffer=False)
        # Not threading.Thread, whose start() waits for the thread to begin.
        _thread.start_new_thread(_watch, (reader, stop))
    except Exception as e:  # no memory left too: the handlers still go in
        with contextlib.suppress(ValueError):  # not the main thread: never set
            signal.set_wakeup_fd(-1)
        # Without memory the thread may run all the same, on this pipe: its
        # number is made once it does. Closed, the pipe's own could be given to
        # another file, which that thread would read.
        if not isinstance(e, MemoryError):
            os.close(reader)
            os.close(writer)
        return _no_watch(e)
    _waker = waker
    return True


def wake_watch():
    """For a stop signal's handler, once it has set the flag: have the thread
    look at it. A pipe still full needs nothing written: the thread has
    something to read, and looks at the flag after each read.

    Where a write to it would wait (Windows before Python 3.12), nothing is
    written: the main thread must never wait here."""
    if _waker is not None:
        try:
            os.write(_waker, b"\0")  # no signal's number
        except Exception:  # not contextlib.suppress, made before it protects
            pass  # nosec B110  # full, or no memory: the flag is set already


def _no_watch(error):
    log(f"No thread to watch for the stop signal: {error}", "error")
    return False


def _watch(reader, stop):
    # Two parts, and nothing outside them: this one never ends without a stop,
    # and never with an error; the next one always ends the process.
    #
    # SIGHUP's number is dropped. Both ends stay open for the process's life: a
    # read never ends empty. One number at a time, kept until it was looked at:
    # without memory, one already read must not be lost, and a read of more has
    # its bytes to copy after it.
    signum = b""
    while True:
        try:
            if stop.is_set():
                break
            signum = signum or os.read(reader, 1)
            if signal.SIGTERM in signum or signal.SIGINT in signum:
                stop.set()
                break  # not another look at the flag: it may find no memory
            signum = b""
        except Exception:  # no memory left: this thread must outlive that
            try:
                time.sleep(0.1)
            except Exception:
                pass  # nosec B110  # it only spares the processor
    try:
        # Never woken: a second signal changes nothing. Its number stays in the
        # pipe, which nobody reads any more: thousands would have to come in
        # this time to fill it, where a write waits (Windows before Python
        # 3.12). time.sleep() waits on the monotonic clock, where a lock's
        # timeout can be on the machine's (#560).
        waited = STOP_TIMEOUT - LAST_LINE_TIMEOUT
        time.sleep(waited)
        _last_words("Still running {}s after the stop signal; exiting", waited)
    finally:
        # Whatever was raised. The code is read now: an error may have ended the
        # loop during the line's second.
        os._exit(_decided or 0)


def decide(exit_code):
    """The code the process ends with, whichever limit ends it; the first one
    stands. The shutdown's first act: STOP_TIMEOUT can end in any of the next."""
    global _decided
    if _decided is None:
        _decided = exit_code


def arm_exit_deadline(exit_code, timeout=None):
    """Exit with exit_code in `timeout` seconds (EXIT_TIMEOUT unless given)
    unless the process has exited by then; return the timer, or None when no
    thread could be started for it (a pids limit, memory exhausted). The timer
    is a daemon thread: it keeps running while the rest of the shutdown waits,
    and dies with the process on a normal exit. Once armed, a later call
    returns the same timer: the first call's code and time stand."""
    global _armed
    decide(exit_code)
    if _armed is not None:
        return _armed
    if timeout is None:
        timeout = EXIT_TIMEOUT
    try:
        timer = threading.Timer(timeout, _deadline_passed, args=(timeout,))
        timer.name = "exit-deadline"
        timer.daemon = True
        timer.start()
    except Exception as e:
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


def _deadline_passed(timeout):
    try:
        _last_words(
            "Shutdown not finished after {}s; exiting with code {}", timeout, _decided
        )
    finally:
        os._exit(_decided or 0)


def _last_words(line, *values):
    # The line and the flush run on a thread of their own, waited for at most
    # LAST_LINE_TIMEOUT: a write blocked on stdout (its lock held by a thread
    # stuck in a write, or a pipe nobody reads) must not hold the exit. Nor
    # must a lock: threading.Thread's start() waits for the thread to begin
    # without a limit, and join(timeout) for as long as the machine's clock says
    # (see time.sleep() in _watch). Without a thread or memory it raises, and the
    # caller exits without the line.
    end = time.monotonic() + LAST_LINE_TIMEOUT
    done = []
    _thread.start_new_thread(_last_line, (done, line, values))
    while not done and time.monotonic() < end:
        time.sleep(0.01)


def _last_line(done, line, values):
    try:
        log(line.format(*values), "error")
        _flush_stdio()
    finally:
        done.append(True)
