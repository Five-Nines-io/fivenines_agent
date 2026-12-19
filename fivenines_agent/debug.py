import threading
import time
from contextlib import ContextDecorator
from functools import wraps
from fivenines_agent.env import dry_run, log_level

_thread_local = threading.local()

LOG_LEVELS = {
    'debug': 0,
    'info': 1,
    'warn': 2,
    'error': 3,
    'critical': 4,
}


class debug(ContextDecorator):
    def __init__(self, name: str):
        self.name = name

    def __enter__(self):
        if dry_run():
            self.start = time.monotonic()
        return self

    def __exit__(self, _exc_type, _exc, _tb):
        if dry_run():
            end = time.monotonic()
            res = getattr(self, '_wrapped_result',
                          getattr(self, 'result', None))
            log(f"{self.name} ({(end - self.start)*1000:.0f} ms): {res!r}", 'debug')
        return False

    def __call__(self, func):
        @wraps(func)
        def wrapper(*args, **kwargs):
            if not dry_run():
                return func(*args, **kwargs)

            start = time.monotonic()
            result = func(*args, **kwargs)
            end = time.monotonic()
            if len(args) > 1:
                log(f"{self.name} - {args[1:]} ({(end - start)*1000:.0f} ms): {result!r}", 'debug')
            else:
                log(f"{self.name} ({(end - start)*1000:.0f} ms): {result!r}", 'debug')
            return result

        return wrapper


def start_log_capture():
    _thread_local.log_buffer = []


def stop_log_capture():
    buffer = getattr(_thread_local, 'log_buffer', None)
    _thread_local.log_buffer = None
    return buffer or []


def current_log_capture():
    """This thread's active capture buffer, or None (see adopt_log_capture)."""
    return getattr(_thread_local, 'log_buffer', None)


def adopt_log_capture(buffer):
    """Send this thread's error lines to another thread's capture buffer.

    Capture is thread-local, so a collector that does its work on a worker
    thread (bounded.call_bounded) would otherwise log its errors past the
    dispatcher's telemetry. list.append is atomic. A worker abandoned past its
    deadline keeps the list it was given: a line it logs later lands in that
    tick's telemetry if the list was already non-empty (stop_log_capture
    returns it as is) and the tick's payload has not been built yet, and is
    lost otherwise (the journal still gets it). The qemu and pbs collectors
    log from their workers and log their own timeout on the caller's thread,
    so the list is not empty when one is abandoned (pbs logs a stall at error
    level for the first stall of a streak only: a later one's late lines may
    reach the journal alone); a per-collector bound (TODOS.md) would have to
    settle this for every collector.
    """
    _thread_local.log_buffer = buffer


def debug_enabled():
    """True when 'debug' messages would actually be emitted.

    log() only checks the level AFTER its argument is built, so callers with
    expensive-to-build messages (json.dumps of a full payload, str() of a large
    dict) must gate on this first or they pay the serialization cost on every
    call even when the message is discarded.
    """
    return LOG_LEVELS[log_level()] <= LOG_LEVELS['debug']


def write_line(line):
    """Print one line to stdout; never raises (#273, #285).

    log() runs inside the except blocks of every thread, and the capabilities
    banner runs in Agent.__init__, so writing a line must never raise:
    raising there ended the synchronizer thread, skipped _cleanup's stop of
    the worker threads, or (the banner, on a full disk) kept the agent from
    starting at all. A line is best effort.
    """
    try:
        try:
            print(line)
        except UnicodeEncodeError:
            # A Windows service's stdout encodes in the ANSI code page
            # with errors="strict", and a localized OS error message can
            # hold a character that code page lacks. start() already
            # makes stdout escape what it cannot encode; this holds
            # wherever start() did not run, and on a surrogateescape
            # stdout. print() encodes the whole line before writing it,
            # so nothing was written.
            print(line.encode("ascii", "backslashreplace").decode("ascii"))
    except Exception:
        # Any other write failure (ENOSPC on OpenRC's log file, a closed
        # pipe or stream) loses the line, never the agent: on a full
        # disk it must keep reporting, since that is the alert.
        pass  # nosec B110  # a line that cannot be written is dropped; there is nowhere to report it


def log(message, level='info'):
    if LOG_LEVELS[log_level()] <= LOG_LEVELS[level]:
        # Written through write_line, which never raises. (An unknown
        # LOG_LEVEL still raises above: #239.)
        write_line(f"[{level.upper()}][thread#{threading.get_native_id()}] {message}")
    # Buffer error messages when capture is active (thread-local).
    # Intentionally outside the log-level check: errors are always
    # captured for backend telemetry regardless of configured log level.
    buffer = getattr(_thread_local, 'log_buffer', None)
    if buffer is not None and level == 'error':
        buffer.append(message)
