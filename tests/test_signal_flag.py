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


def test_a_wait_under_way_is_woken():
    flag = SignalFlag()
    timer = threading.Timer(0.05, flag.set)
    timer.start()
    before = time.monotonic()
    assert flag.wait(20) is True
    assert time.monotonic() - before < 10
    timer.join()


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


@pytest.mark.parametrize("act", [wait, threading.Event.clear])
def test_an_event_would_be_stuck(act):
    # That the tests above see what they are there for.
    assert at_every_line(threading.Event, act, patience=1)[-1] == ([], None)


NO_TIME = """
from fivenines_agent.signal_flag import SignalFlag
print([SignalFlag().wait(timeout) for timeout in (0, -0.5, -1)])
"""

# SIGHUP's handler, slow, ends after the time of the loop's wait on the other
# flag: that wait must end then, and not begin again without an end.
LATE = """
import signal, time
from fivenines_agent.signal_flag import SignalFlag
flag = SignalFlag()
signal.signal(signal.SIGALRM, lambda *_: time.sleep(0.3))
signal.setitimer(signal.ITIMER_REAL, 0.1)
print(flag.wait(0.2))
"""

STORM = """
import random, signal, time
from fivenines_agent.signal_flag import SignalFlag
flag = SignalFlag()
signal.signal(signal.SIGALRM, lambda *_: flag.set())
rounds, end = 0, time.monotonic() + 1.5
while time.monotonic() < end:
    flag.clear()
    signal.setitimer(signal.ITIMER_REAL, random.uniform(0.000005, 0.0003))
    while not flag.wait(0.05):
        pass
    rounds += 1
print(rounds)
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


def test_no_time_left_is_no_wait():
    assert printed_by(NO_TIME) == "[False, False, False]"


real_signals = pytest.mark.skipif(
    not hasattr(signal, "setitimer"), reason="no setitimer"
)


@real_signals
def test_a_handler_that_ends_after_the_time_of_the_wait():
    assert printed_by(LATE) == "False"


@real_signals
def test_a_storm_of_real_signals():
    assert int(printed_by(STORM)) > 20
