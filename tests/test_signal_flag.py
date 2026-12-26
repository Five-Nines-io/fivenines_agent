"""The flags the signal handlers set: a signal can come at any line, and in the
middle of the system's own wait."""

import signal
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

import fivenines_agent.agent as agent_module
from fivenines_agent.signal_flag import SignalFlag


def test_the_agent_uses_it_for_every_flag_a_handler_sets():
    assert isinstance(agent_module.exit_event, SignalFlag)
    assert isinstance(agent_module.refresh_permissions_event, SignalFlag)


def test_the_flag():
    flag = SignalFlag()
    assert flag.is_set() is False
    before = time.monotonic()
    assert flag.wait(0.05) is False
    assert time.monotonic() - before >= 0.04
    flag.set()
    assert flag.is_set() is True
    flag.set()
    # Every wait sees it, not the first one alone.
    assert [flag.wait(60), flag.wait(60)] == [True, True]
    flag.clear()
    assert flag.is_set() is False
    # Nothing is left of the set() before.
    before = time.monotonic()
    assert flag.wait(0.05) is False
    assert time.monotonic() - before >= 0.04


def interrupted_at(line, act, handler, patience):
    """Run `act` with `handler` called before its line number `line`, in it or
    in what it calls, as Python calls a signal's: on the same thread, with
    every lock held there. Return [what act returned], [] when it is stuck, and
    whether it has that many lines."""
    seen, returned = [], []

    def trace(frame, event, _arg):
        if event == "line":
            seen.append(frame.f_lineno)
            if len(seen) == line:
                handler()
        return trace

    def run():
        sys.settrace(trace)
        try:
            result = act()
        finally:
            sys.settrace(None)
        returned.append(result)

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    thread.join(patience)
    return returned, len(seen) >= line


def at_every_line(new, act, patience=10):
    """[(line, what act returned)] with set() called before each line of it."""
    found = []
    for line in range(1, 200):
        flag = new()
        returned, reached = interrupted_at(line, lambda: act(flag), flag.set, patience)
        if not reached:
            return found
        found.append((returned, flag.is_set() if returned else None))
        if not returned:
            return found
    raise AssertionError("no end to it")


def wait(flag):
    return flag.wait(0.01)


def test_no_memory_for_a_second_set():
    """The flag is set all the same, and set() says so: the thread that called
    it would otherwise not begin the stop's limit."""

    class Held:
        def release(self):
            raise MemoryError  # in place of the RuntimeError of an open lock

    # A lock is open with the flag down too: in the middle of a clear().
    for already_set in (False, True):
        flag = SignalFlag()
        if already_set:
            flag.set()
        flag._held = Held()
        flag.set()
        assert flag.is_set() is True


def test_a_signal_at_any_line_of_a_wait():
    found = at_every_line(SignalFlag, wait)
    assert len(found) >= 3
    assert all(result == ([True], True) for result in found)


def test_a_signal_at_any_line_of_a_clear():
    found = at_every_line(SignalFlag, SignalFlag.clear)
    assert all(returned == [None] for returned, _is_set in found)
    # Up to the line that lowers the flag, the round that asked for clear()
    # answers that signal too. After it, the next round does.
    left = [is_set for _returned, is_set in found]
    assert left == sorted(left)
    assert (left[0], left[-1]) == (False, True)


def test_a_signal_at_any_line_of_a_set():
    # SIGTERM twice, or SIGINT after it: the second handler runs in the first.
    found = at_every_line(SignalFlag, SignalFlag.set)
    assert len(found) >= 3
    assert all(result == ([None], True) for result in found)


def test_set_by_two_threads_at_once():
    # A stop is: by the handler, and by shutdown.watch_stop's thread.
    errors, before = [], sys.getswitchinterval()

    def raise_it(flag, start):
        start.wait()
        try:
            flag.set()
        except BaseException as e:
            errors.append(e)

    sys.setswitchinterval(1e-6)
    try:
        for _ in range(300):
            flag, start = SignalFlag(), threading.Barrier(3)
            threads = [
                threading.Thread(target=raise_it, args=(flag, start)) for _ in "ab"
            ]
            for thread in threads:
                thread.start()
            start.wait()
            assert flag.wait(10) is True
            for thread in threads:
                thread.join(10)
            assert flag.wait(10) is True
            flag.clear()
            assert flag.wait(0) is False
    finally:
        sys.setswitchinterval(before)
    assert errors == []


@pytest.mark.parametrize("act", [wait, threading.Event.clear])
def test_an_event_would_be_stuck(act):
    # That the tests above see what they are there for.
    assert at_every_line(threading.Event, act, patience=1)[-1] == ([], None)


NO_TIME = """
from fivenines_agent.signal_flag import SignalFlag
print([SignalFlag().wait(timeout) for timeout in (0, -0.5, -1)])
"""

# waiting(frame): whether that thread is on the line of the wait.
WAITING = """
import inspect, random, signal, sys, threading, time
from fivenines_agent.signal_flag import SignalFlag
source, first = inspect.getsourcelines(SignalFlag.wait)
at = first + ["timeout=" in line for line in source].index(True)
def waiting(frame):
    return frame.f_code is SignalFlag.wait.__code__ and frame.f_lineno == at
flag = SignalFlag()
"""

WOKEN = """
found, main = [], threading.get_ident()
def wake():
    while not waiting(sys._current_frames()[main]):
        time.sleep(0.001)
    time.sleep(0.1)
    found.append(waiting(sys._current_frames()[main]))
    flag.set()
threading.Thread(target=wake, daemon=True).start()
before = time.monotonic()
found.append(flag.wait(20))
print(found, time.monotonic() - before < 10)
"""

# SIGHUP's handler, slow, ends after the time of the loop's wait on the other
# flag: that wait must end then, and not begin again without an end.
LATE = """
interrupted = []
def slow(_signum, frame):
    interrupted.append(waiting(frame))
    time.sleep(0.3)
signal.signal(signal.SIGALRM, slow)
# Again when the signal came before the wait.
while True not in interrupted:
    signal.setitimer(signal.ITIMER_REAL, 0.1)
    answer = flag.wait(0.2)
print(answer)
"""

# How many waits a signal ended, in a second and a half or more on a slow
# machine. Were they to last to their end, there would be ten at most.
STORM = """
ended = 0
def ring(_signum, frame):
    global ended
    ended += waiting(frame)
    flag.set()
signal.signal(signal.SIGALRM, ring)
start = time.monotonic()
while time.monotonic() - start < (1.5 if ended > 20 else 20):
    flag.clear()
    signal.setitimer(signal.ITIMER_REAL, random.uniform(0.000005, 0.001))
    while not flag.wait(2):
        pass
print(ended)
"""


def printed_by(script):
    # In a process of its own: one stuck there could not be ended from here.
    ran = subprocess.run(
        [sys.executable, "-c", script],
        cwd=Path(__file__).parents[1],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert ran.returncode == 0, ran.stderr
    return ran.stdout.strip()


def test_a_wait_under_way_is_woken():
    assert printed_by(WAITING + WOKEN) == "[True, True] True"


def test_no_time_left_is_no_wait():
    assert printed_by(NO_TIME) == "[False, False, False]"


real_signals = pytest.mark.skipif(
    not hasattr(signal, "setitimer"), reason="no setitimer"
)


@real_signals
def test_a_handler_that_ends_after_the_time_of_the_wait():
    assert printed_by(WAITING + LATE) == "False"


@real_signals
def test_a_storm_of_real_signals():
    assert int(printed_by(WAITING + STORM)) > 20
