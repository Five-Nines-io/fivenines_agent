"""A flag that a signal handler sets."""

from contextlib import suppress
from threading import Lock


class SignalFlag:
    """What the loop needs of threading.Event, for a flag set in a handler.

    Python runs a signal's handler on the main thread, in the middle of
    whatever it does. An Event holds a lock for a few instructions of wait()
    and of clear(), and set() takes that same lock: a signal that came just
    there left the handler waiting for its own thread, for ever, and the agent
    was stopped by its service manager's kill.

    Here the handler takes no lock. The flag is what counts, and a lock that is
    always held only makes the wait last: set() releases it, which never waits.
    Not queue.SimpleQueue: up to and including Python 3.12, a signal whose
    handler runs past the end of a get(timeout) makes that get wait for ever.

    One thread waits at a time. A signal that comes in the instant between
    Python's last look at the signals and the wait of the system itself is seen
    when that wait ends, as with an Event: at most WATCHDOG_FEED_PERIOD later
    in the agent's loop. On Windows no signal interrupts a wait, whichever is
    used.
    """

    def __init__(self):
        self._is_set = False
        self._held = Lock()
        self._held.acquire()

    def is_set(self):
        return self._is_set

    def set(self):
        self._is_set = True
        # Released already by a set() that no wait() has seen yet.
        with suppress(RuntimeError):
            self._held.release()

    def clear(self):
        # In this order: a signal in between leaves the flag set.
        self._is_set = False
        self._held.acquire(blocking=False)

    def wait(self, timeout):
        """Whether the flag is set, once it is or `timeout` seconds from now."""
        if not self._is_set:
            # Never -1, which is for ever.
            self._held.acquire(timeout=max(timeout, 0))
        return self._is_set
