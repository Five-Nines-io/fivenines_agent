"""A flag that a signal handler sets."""

import os
import select
import weakref
from threading import Lock

# What a pipe holds at most on the systems that have poll().
PIPE_BYTES = 65536


def _pipe():
    """A pipe's two ends, neither of which ever waits; None where the wait uses
    a lock: on Windows, which has no poll(), or where the system gives no such
    pipe (no descriptor left)."""
    if not hasattr(select, "poll"):
        return None
    ends = ()
    try:
        ends = os.pipe()
        for end in ends:
            os.set_blocking(end, False)
    except OSError:
        _close(ends)
        return None
    return ends


def _close(ends):
    for end in ends:
        os.close(end)


class SignalFlag:
    """What the loop needs of threading.Event, for a flag set in a handler.

    Python runs a signal's handler on the main thread, in the middle of
    whatever it does. An Event holds a lock for a few instructions of wait()
    and of clear(), and set() takes that same lock: a signal that came just
    there left the handler waiting for its own thread, for ever, and the agent
    was stopped by its service manager's kill.

    Here the handler takes no lock. The flag is what counts, and what is waited
    for only makes the wait last: a byte in a pipe, which set() writes without
    ever waiting. poll() is given a duration. The timeout of a lock is a time of
    the wall clock for a Python built against a glibc before 2.30, as ours is: a
    clock set back during the wait made it last that much longer (#560).

    Without a pipe it is a lock that is always held, and that set() releases,
    which never waits. Not queue.SimpleQueue: up to and including Python 3.12, a
    signal whose handler runs past the end of a get(timeout) makes that get wait
    for ever.

    Any thread may wait, and any may set it: the handlers do, and so does
    shutdown.watch_stop's thread for a stop, which ends a wait the handler comes
    too late for (a signal in the instant between Python's last look at the
    signals and the wait of the system itself, or on Windows, where no signal
    interrupts a wait before Python 3.14). Without that thread the flag is seen
    when the wait ends, as with an Event.
    """

    def __init__(self):
        self._is_set = False
        self._held = Lock()
        self._held.acquire()
        self._ends = _pipe()
        if self._ends is not None:
            # Not at the interpreter's exit, where a thread may still wait.
            weakref.finalize(self, _close, self._ends).atexit = False

    def is_set(self):
        return self._is_set

    def set(self):
        self._is_set = True
        self._wake()

    def _wake(self):
        """End the waits under way, and the next ones, until _forget()."""
        try:
            if self._ends is None:
                self._held.release()
            else:
                os.write(self._ends[1], b"\0")
        except Exception:
            # Released already, or a pipe that is full, which wakes as well. Not
            # these two errors alone: without the memory to make one, another
            # comes in its place, and the caller must know that the flag is set.
            pass  # nosec B110  # the flag is what counts

    def _forget(self):
        """Take back what woke the waits, unless the flag is set by then: a
        set() that comes meanwhile must still end a wait under way."""
        if self._ends is None:
            self._held.acquire(blocking=False)
        else:
            try:
                os.read(self._ends[0], PIPE_BYTES)
            except BlockingIOError:
                pass  # empty
        if self._is_set:
            self._wake()

    def clear(self):
        # In this order: a signal in between leaves the flag set.
        self._is_set = False
        self._forget()

    def wait(self, timeout):
        """Whether the flag is set, once it is or `timeout` seconds from now,
        None for no limit."""
        if not self._is_set:
            # Never less than 0, which is for ever too.
            if self._sleep(timeout if timeout is None else max(timeout, 0)):
                # For the other waits; or a set() that a clear() overtook.
                self._forget()
        return self._is_set

    def _sleep(self, seconds):
        """Whether something ended the wait before its time."""
        if self._ends is None:
            return self._held.acquire(timeout=-1 if seconds is None else seconds)
        # One for each wait: a poll object serves one thread at a time.
        poll = select.poll()
        poll.register(self._ends[0], select.POLLIN)
        return bool(poll.poll(None if seconds is None else seconds * 1000))
