"""The agent's exit is bounded (#284, #287).

The unit tests drive fivenines_agent.shutdown directly. The fresh-interpreter
tests are the claim itself: a process whose worker threads are stuck still
exits, with the exit code the agent chose, because only a real interpreter
joins its non-daemon threads at exit.
"""

import ast
import contextlib
import gc
import os
import queue
import signal
import subprocess
import sys
import threading
import time
import types
import uuid
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import MagicMock

import pytest

import fivenines_agent.agent as agent_module
from fivenines_agent import agent_update, shutdown
from fivenines_agent.agent import Agent
from fivenines_agent.docker_image_inventory import ImageInventoryUploader
from fivenines_agent.log_uploader import LogUploader
from fivenines_agent.synchronization_queue import SynchronizationQueue
from fivenines_agent.synchronizer import Synchronizer

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# A fresh interpreter takes a moment to import the agent: generous, and still
# far below "never exits".
_SUBPROCESS_TIMEOUT = 60

_NOT_DECIDED = shutdown._decided


@pytest.fixture(autouse=True)
def _fresh_deadline(monkeypatch):
    """Each test arms its own deadline; one left armed is cancelled before the
    test's patches of shutdown.os are undone, so it can never reach the real
    os._exit and end the test run."""
    monkeypatch.setattr(shutdown, "_armed", None)
    monkeypatch.setattr(shutdown, "_decided", _NOT_DECIDED)
    monkeypatch.setattr(shutdown, "_waker", None)
    yield
    if shutdown._armed is not None:
        shutdown._armed.cancel()
        shutdown._armed.join(5)


def _blocked_thread(release, daemon=True):
    thread = threading.Thread(target=release.wait, daemon=daemon)
    thread.start()
    return thread


def test_join_all_shares_one_deadline_between_the_threads():
    """Each join gets what is left, not the whole timeout: two stuck workers
    must not double the wait (the image inventory and apt state joins used to
    add up, 10s + 5s, on top of an unbounded synchronizer join)."""
    release = threading.Event()
    stuck = [_blocked_thread(release), _blocked_thread(release)]
    try:
        started = time.monotonic()
        alive = shutdown.join_all(stuck, timeout=0.5)
        waited = time.monotonic() - started
        assert alive == stuck
        # gstack-timing-ok: the shared deadline is the contract (0.5s for both, not 0.5s each)
        assert waited < 0.9
    finally:
        release.set()


def test_join_all_skips_absent_workers_and_reports_only_live_ones():
    finished = threading.Thread(target=lambda: None)
    finished.start()
    release = threading.Event()
    stuck = _blocked_thread(release)
    try:
        assert shutdown.join_all([None, finished, stuck, None], timeout=0.2) == [stuck]
    finally:
        release.set()


def test_join_all_waits_for_a_worker_that_finishes_in_time():
    worker = threading.Thread(target=time.sleep, args=(0.1,))
    worker.start()
    assert shutdown.join_all([worker], timeout=5) == []


def test_the_exit_deadline_is_a_daemon_timer_that_exits_with_the_code(monkeypatch):
    exited = threading.Event()
    calls = []

    def fake_exit(code):
        calls.append(code)
        exited.set()

    logged = MagicMock()
    monkeypatch.setattr(shutdown, "os", types.SimpleNamespace(_exit=fake_exit))
    monkeypatch.setattr(shutdown, "log", logged)
    monkeypatch.setattr(shutdown, "LAST_LINE_TIMEOUT", 30)
    timer = shutdown.arm_exit_deadline(1, timeout=0.05)
    assert timer.daemon is True
    assert timer.name == "exit-deadline"
    assert exited.wait(5)
    assert calls == [1]
    logged.assert_called_once_with(
        "Shutdown not finished after 0.05s; exiting with code 1", "error"
    )


def test_the_exit_deadline_exits_even_when_stdout_cannot_be_flushed(monkeypatch):
    exited = threading.Event()

    class _Broken:
        def flush(self):
            raise OSError(28, "No space left on device")

    monkeypatch.setattr(
        shutdown, "os", types.SimpleNamespace(_exit=lambda code: exited.set())
    )
    monkeypatch.setattr(shutdown, "log", MagicMock())
    monkeypatch.setattr(sys, "stdout", _Broken())
    shutdown.arm_exit_deadline(0, timeout=0.01)
    assert exited.wait(5)


def test_the_exit_deadline_does_not_wait_for_a_blocked_log_line(monkeypatch):
    """A write blocked on stdout (a pipe nobody reads, its lock held by a
    thread stuck in a write) costs the deadline LAST_LINE_TIMEOUT, then it
    exits without the line."""
    exited = threading.Event()
    never = threading.Event()
    monkeypatch.setattr(
        shutdown, "os", types.SimpleNamespace(_exit=lambda code: exited.set())
    )
    monkeypatch.setattr(shutdown, "log", lambda *args: never.wait())
    monkeypatch.setattr(shutdown, "LAST_LINE_TIMEOUT", 0.05)
    shutdown.arm_exit_deadline(1, timeout=0.01)
    try:
        assert exited.wait(5)
    finally:
        never.set()


def _starts_with(monkeypatch, start):
    monkeypatch.setattr(
        shutdown, "_thread", types.SimpleNamespace(start_new_thread=start)
    )


NO_THREAD = [RuntimeError("can't start new thread"), MemoryError()]


@pytest.mark.parametrize("error", NO_THREAD, ids=["thread", "memory"])
def test_the_exit_deadline_exits_when_no_thread_can_log_its_line(monkeypatch, error):
    calls = []
    monkeypatch.setattr(shutdown, "os", types.SimpleNamespace(_exit=calls.append))
    _starts_with(monkeypatch, MagicMock(side_effect=error))
    monkeypatch.setattr(shutdown, "_decided", 2)
    with contextlib.suppress(type(error)):  # os._exit does not come back
        shutdown._deadline_passed(9)
    assert calls == [2]


@pytest.mark.parametrize("step", ["__init__", "start"])
def test_a_deadline_that_cannot_start_is_logged_and_the_shutdown_goes_on(
    monkeypatch, step
):
    """Out of threads (a pids limit) or of memory: no deadline, never an
    exception out of _cleanup before the workers are stopped."""

    def refused(self, *args, **kwargs):
        raise NO_THREAD[1] if step == "__init__" else NO_THREAD[0]

    logged = MagicMock()
    monkeypatch.setattr(shutdown, "log", logged)
    monkeypatch.setattr(threading.Timer, step, refused)
    assert shutdown.arm_exit_deadline(1) is None
    ((line, level),) = [one.args for one in logged.call_args_list]
    assert line.startswith("Shutdown has no exit deadline: ") and level == "error"


def test_the_default_bounds_are_read_when_called(monkeypatch):
    """A changed JOIN_TIMEOUT / EXIT_TIMEOUT applies to the next call, so the
    fresh-interpreter tests can shorten them."""
    worker = MagicMock()
    worker.is_alive.return_value = False
    monkeypatch.setattr(shutdown, "JOIN_TIMEOUT", 0.05)
    assert shutdown.join_all([worker]) == []
    (waited,) = worker.join.call_args.args
    # The patched 0.05, not the 6s default. No closer than that: Windows'
    # monotonic clock moves in steps of about 16 ms, and a step between
    # join_all()'s two readings leaves 0.034.
    assert waited < 1
    monkeypatch.setattr(shutdown, "os", types.SimpleNamespace(_exit=MagicMock()))
    monkeypatch.setattr(shutdown, "EXIT_TIMEOUT", 600)
    assert shutdown.arm_exit_deadline(0).interval == 600


def test_a_second_arm_keeps_the_first_deadline(monkeypatch):
    """Agent.run's error path arms it before its lines, _cleanup again: one
    deadline, the first call's code and time."""
    monkeypatch.setattr(shutdown, "os", types.SimpleNamespace(_exit=MagicMock()))
    first = shutdown.arm_exit_deadline(1, timeout=600)
    assert shutdown.arm_exit_deadline(0, timeout=1) is first
    assert first.interval == 600
    assert (first.args, shutdown._decided) == ((600,), 1)


def test_exit_now_flushes_then_exits_with_the_code(monkeypatch):
    order = []

    class _Stream:
        def __init__(self, name):
            self.name = name

        def flush(self):
            order.append(self.name)

    monkeypatch.setattr(sys, "stdout", _Stream("stdout"))
    monkeypatch.setattr(sys, "stderr", _Stream("stderr"))
    monkeypatch.setattr(
        shutdown, "os", types.SimpleNamespace(_exit=lambda code: order.append(code))
    )
    shutdown.exit_now(3)
    assert order == ["stdout", "stderr", 3]


def test_the_defaults_fit_under_winsws_stop_timeout():
    """WinSW kills the agent 10s after a stop (windows/winsw/fivenines-agent.xml):
    the joins come first, the hard exit after them (its last line given at
    most LAST_LINE_TIMEOUT), all before that."""
    assert (
        shutdown.JOIN_TIMEOUT
        < shutdown.EXIT_TIMEOUT
        < shutdown.EXIT_TIMEOUT + shutdown.LAST_LINE_TIMEOUT
        < 10
    )
    with open(os.path.join(REPO_ROOT, "windows", "winsw", "fivenines-agent.xml")) as f:
        assert "<stoptimeout>10 sec</stoptimeout>" in f.read()


def test_the_stops_limit_fits_under_every_service_managers_own():
    """What each waits before it kills, WinSW aside: the service gets no signal
    there."""

    def text(name):
        with open(os.path.join(REPO_ROOT, name), encoding="ascii") as f:
            return f.read()

    assert "\nTimeoutStopSec=60\n" in text("fivenines-agent.service")
    assert '\nretry="SIGTERM/60/SIGKILL/5"\n' in text("fivenines-agent.openrc")
    assert "\nUSER_STOP_WAIT=60\n" in text("fivenines_updater.sh")
    assert shutdown.STOP_TIMEOUT < 60 - 10


# --- the stop signal's own thread and limit (#443) ---


@pytest.fixture
def reads(monkeypatch):
    """The watching thread's own reads: `come` gets one item each time it is
    about to read, and it goes on only while `go` is set."""
    come, go, read = queue.Queue(), threading.Event(), os.read
    go.set()

    def gated(fd, size):
        come.put(size)
        go.wait()
        return read(fd, size)

    monkeypatch.setattr(os, "read", gated)
    return types.SimpleNamespace(come=come, go=go)


def _no_limit(monkeypatch):
    """The process ends as soon as the signal is read; the last line has all
    the time a slow machine needs."""
    monkeypatch.setattr(shutdown, "STOP_TIMEOUT", 30)
    monkeypatch.setattr(shutdown, "LAST_LINE_TIMEOUT", 30)


@pytest.fixture
def watched(monkeypatch, reads):
    """The thread's loop over a pipe of the test's, its limit cut to nothing."""
    exits = []
    ended = threading.Event()

    def fake_exit(code):
        exits.append(code)
        ended.set()

    monkeypatch.setattr(os, "_exit", fake_exit)
    _no_limit(monkeypatch)
    logged = MagicMock()
    monkeypatch.setattr(shutdown, "log", logged)
    reader, writer = os.pipe()
    stop = threading.Event()
    thread = threading.Thread(target=shutdown._watch, args=(reader, stop), daemon=True)
    yield types.SimpleNamespace(
        thread=thread, write=writer, stop=stop, ended=ended, exits=exits, logged=logged
    )
    os.write(writer, bytes([signal.SIGTERM]))
    thread.join(10)
    os.close(reader)
    os.close(writer)


@pytest.mark.parametrize("signum", [signal.SIGTERM, signal.SIGINT])
def test_a_stop_signal_sets_the_flag_then_ends_the_process(watched, reads, signum):
    watched.thread.start()
    reads.come.get(timeout=10)
    os.write(watched.write, bytes([1]))  # SIGHUP
    # Back at its read: it has looked at that one. One number each time: more
    # would have to be copied, and are lost when there is no memory for it.
    assert reads.come.get(timeout=10) == 1
    assert not watched.stop.is_set()
    assert watched.exits == []
    # Several signals can be read at once.
    os.write(watched.write, bytes([1, signum]))
    assert watched.stop.wait(10) and watched.ended.wait(10)
    assert watched.exits == [0]
    watched.logged.assert_called_once_with(
        "Still running 0s after the stop signal; exiting", "error"
    )


def test_a_flag_the_handler_set_is_seen_after_any_number(watched, reads):
    """The stop's own number was lost: the handler set the flag, then wrote."""
    watched.thread.start()
    reads.come.get(timeout=10)
    watched.stop.set()
    os.write(watched.write, b"\0")
    assert watched.ended.wait(10)
    assert watched.exits == [0]


def test_a_read_that_finds_no_memory_does_not_end_the_watch(watched, monkeypatch):
    read, failed = os.read, []

    def once(fd, size):
        if not failed:
            failed.append(1)
            raise MemoryError
        return read(fd, size)

    monkeypatch.setattr(os, "read", once)
    watched.thread.start()
    os.write(watched.write, bytes([signal.SIGTERM]))
    assert watched.ended.wait(10)
    assert failed == [1] and watched.exits == [0]


def test_a_number_already_read_is_not_lost_for_want_of_memory(watched):
    """Read once from the pipe, it is there no more."""
    flag, failed = watched.stop.set, []

    def once():
        if not failed:
            failed.append(1)
            raise MemoryError
        flag()

    watched.stop.set = once
    watched.thread.start()
    os.write(watched.write, bytes([signal.SIGTERM]))
    assert watched.ended.wait(10)
    assert failed == [1] and watched.exits == [0]


def test_the_stops_limit_ends_with_the_code_decided(watched, monkeypatch):
    """An error had ended the loop: its 1 stands, whichever limit comes first."""
    shutdown.arm_exit_deadline(1, timeout=600)
    shutdown.arm_exit_deadline(0, timeout=600)
    watched.thread.start()
    os.write(watched.write, bytes([signal.SIGTERM]))
    assert watched.ended.wait(10)
    assert watched.exits == [1]


def test_an_error_during_the_last_line_keeps_its_code(watched, monkeypatch):
    """The loop ends on an error while the line is being written."""
    monkeypatch.setattr(
        shutdown, "log", lambda line, level: shutdown.arm_exit_deadline(1, timeout=600)
    )
    watched.thread.start()
    os.write(watched.write, bytes([signal.SIGTERM]))
    assert watched.ended.wait(10)
    assert watched.exits == [1]


# Value: protects=the 45 seconds themselves, the last line's included, whatever
# comes meanwhile; fails_when=a second signal or the shutdown starts the limit
# again, the line's second comes on top, or something is waited for with a lock;
# why_new=found by reviews, and no test may count seconds on a slow machine;
# seam=a clock of the test's, which only the module's own sleeps move, and a last
# line whose thread never says a word; no_claim=the real clock.
def test_the_real_limit_holds_a_second_signal_the_shutdown_and_the_line(monkeypatch):
    class Exited(BaseException):
        pass

    now, slept = [1000.0], []
    reader, writer = os.pipe()
    os.write(writer, bytes([signal.SIGTERM]))

    def sleep(seconds):
        if not slept:
            os.write(writer, bytes([signal.SIGINT]))
            shutdown.arm_exit_deadline(0, timeout=600)
        slept.append(seconds)
        now[0] += seconds

    monkeypatch.setattr(
        shutdown,
        "time",
        types.SimpleNamespace(monotonic=lambda: now[0], sleep=sleep),
    )
    _starts_with(monkeypatch, lambda function, args: 1)
    monkeypatch.setattr(os, "_exit", MagicMock(side_effect=Exited))
    try:
        with pytest.raises(Exited):
            shutdown._watch(reader, threading.Event())
    finally:
        os.close(reader)
        os.close(writer)
    assert slept[0] == 44
    assert now[0] - 1000 == pytest.approx(45, abs=0.05)


class _Exited(BaseException):
    pass


class _NeverEnds(BaseException):
    pass


class _FailingCalls(ast.NodeTransformer):
    """Every call of the functions below goes through `_do`, but the exit."""

    def visit_Call(self, node):
        name = ast.unparse(node.func)
        self.generic_visit(node)
        if name == "os._exit":
            return node
        return ast.Call(
            ast.Name("_do", ast.Load()), [ast.Constant(name), node.func] + node.args, []
        )


ENDS = ("_watch", "_deadline_passed", "_last_words")


def _tree():
    with open(shutdown.__file__, encoding="ascii") as f:
        return ast.parse(f.read())


def _end(entry, fails_from, for_good, spared=None, signals=(1, signal.SIGTERM)):
    """Run `entry`, a function of shutdown.py that ends the process, with a
    MemoryError for the call number `fails_from`, or for each one from there on
    but those named `spared`: the calls made, and what the clock says at the
    exit. Memory comes back after a while when nothing has ended by then, which
    is said."""
    module = types.ModuleType("copy_of_shutdown")
    tree = _tree()
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name in ENDS:
            _FailingCalls().visit(node)
    ast.fix_missing_locations(tree)
    exec(compile(tree, shutdown.__file__, "exec"), module.__dict__)
    calls, stop, now, unread = [], threading.Event(), [0.0], list(signals)
    enough = fails_from + 3000  # calls: no run that ends makes as many
    seen = types.SimpleNamespace(calls=calls, memory_came_back=False, stop_seen=None)
    seen.stop_seen_at = 0.0

    def do(name, function, *args):
        calls.append(name)
        number = len(calls)
        if number > enough:
            raise _NeverEnds
        if for_good and number > fails_from + 1000:
            seen.memory_came_back = True
        elif number == fails_from or for_good and number > fails_from:
            if name != spared:
                raise MemoryError
        answer = function(*args)
        if name == "stop.set" or name == "stop.is_set" and answer:
            if not seen.stop_seen:
                seen.stop_seen, seen.stop_seen_at = number, now[0]
        return answer

    def sleep(seconds):
        now[0] += seconds

    def leave(code):
        raise _Exited(code)

    module._do = do
    module.os = types.SimpleNamespace(
        read=lambda fd, size: bytes([unread.pop(0)]), _exit=leave
    )
    module.time = types.SimpleNamespace(monotonic=lambda: now[0], sleep=sleep)
    module._thread = types.SimpleNamespace(start_new_thread=lambda f, args: None)
    module._decided = 7
    with pytest.raises(_Exited) as exited:
        module._watch(3, stop) if entry == "_watch" else module._deadline_passed(8)
    assert exited.value.args == (7,)
    assert stop.is_set() is (entry == "_watch")
    seen.at = now[0]
    return seen


# Value: protects=the stop's limit and the exit's own end the process, with the
# code decided, whichever of their calls finds no memory left, today's calls or
# one added later; and the thread that watches ends nothing without a stop;
# fails_when=a call is put outside the two protected parts; why_new=three reviews
# (#443) each found one more such call by reading; seam=the module's own source,
# each call of it counted and made to fail, with a clock and a pipe of the
# test's; no_claim=a thread that finds no memory before it comes to them.
@pytest.mark.parametrize(
    "for_good, spared",
    [(False, None), (True, None), (True, "time.sleep")],
    ids=["once", "for good", "for good but the pauses"],
)
@pytest.mark.parametrize("entry", ["_watch", "_deadline_passed"])
def test_no_memory_for_any_one_call_still_ends_the_process(entry, for_good, spared):
    whole = _end(entry, 0, False)
    assert "_last_words" in whole.calls and "time.sleep" in whole.calls
    limit = 45 if entry == "_watch" else shutdown.LAST_LINE_TIMEOUT
    assert whole.at == pytest.approx(limit, abs=0.05)
    for number in range(1, len(whole.calls) + 1):
        ended = _end(entry, number, for_good, spared)
        where = (number, whole.calls[number - 1])
        if entry == "_watch" and number <= whole.stop_seen:
            # Before the stop was seen: it waits for memory, however long. The
            # limit is counted from when it is seen.
            assert ended.memory_came_back is for_good, where
            assert 44 <= ended.at - ended.stop_seen_at <= limit + 0.05, where
        else:
            # Once it was: within the limit, with no memory at all.
            assert not ended.memory_came_back, where
            assert ended.at <= limit + 0.05, where


def test_the_threads_that_end_the_process_have_nothing_unprotected():
    """What a call is made with needs memory too: by their shape, nothing of the
    two functions runs outside a `try` that catches it or ends in the exit."""
    bodies = {node.name: node.body for node in _tree().body if hasattr(node, "name")}
    first, loop, end = bodies["_watch"]
    assert ast.unparse(first) == "signum = b''"
    assert isinstance(loop, ast.While) and ast.unparse(loop.test) == "True"
    (tried,) = loop.body
    assert ast.unparse(tried.handlers[0].type) == "Exception"
    (pause,) = tried.handlers[0].body
    assert ast.unparse(pause.handlers[0]).split() == ["except", "Exception:", "pass"]
    (deadline,) = bodies["_deadline_passed"]
    for last in (end, deadline):
        assert isinstance(last, ast.Try) and not last.handlers
        (exits,) = last.finalbody
        assert ast.unparse(exits) == "os._exit(_decided or 0)"


# Value: protects=the 1 of an error that ended the loop, whichever call of the
# shutdown's beginning the stop's limit ends in: with a 0, WinSW reads a clean
# stop and starts nothing again; fails_when=the code is decided after one of
# them; why_new=a review (#443) found it decided after the queue was trimmed;
# seam=the calls are _begin_shutdown's own, counted as sys.setprofile tells of
# them, on a real queue; at each one the watching thread's own function ends, its
# 44 seconds over; no_claim=the instant between the error and this call.
def test_the_code_is_decided_before_any_call_of_the_shutdown(monkeypatch):
    class Sender:
        def stop(self):
            pass

    agent = Agent.__new__(Agent)
    agent.queue, agent.synchronizer = SynchronizationQueue(maxsize=5), Sender()
    agent.queue.put({"get_config": True})
    stop, codes, begun = threading.Event(), [], []
    stop.set()

    def leave(code):
        raise _Exited(code)

    monkeypatch.setattr(shutdown, "os", types.SimpleNamespace(_exit=leave))
    monkeypatch.setattr(shutdown, "_last_words", lambda *_args: None)
    monkeypatch.setattr(
        shutdown,
        "time",
        types.SimpleNamespace(sleep=lambda _s: None, monotonic=time.monotonic),
    )
    monkeypatch.setattr(agent_module, "dry_run", lambda: False)
    monkeypatch.setattr(shutdown, "EXIT_TIMEOUT", 600)

    def profile(frame, event, arg):
        if event not in ("call", "c_call"):
            return
        called = frame.f_code if event == "call" else arg
        if called is Agent._begin_shutdown.__code__:
            begun.append(called)
        elif begun and getattr(called, "co_name", None) != "decide":
            with pytest.raises(_Exited) as ended:
                shutdown._watch(None, stop)
            codes.append((ended.value.args[0], str(called)))

    sys.setprofile(profile)
    try:
        agent._begin_shutdown(1)
    finally:
        sys.setprofile(None)
    assert [one for one in codes if one[0] != 1] == []
    # All of it was gone through: the queue, the sender, the timer.
    names = " ".join(name for _code, name in codes)
    assert "keep_newest" in names and "arm_exit_deadline" in names
    assert "Sender" in names or " stop" in names


def test_the_last_line_says_it_is_done_even_when_it_cannot_be_written(monkeypatch):
    """Or the exit would wait its whole second for it."""
    logged, flushed, done = MagicMock(), MagicMock(), []
    monkeypatch.setattr(shutdown, "log", logged)
    monkeypatch.setattr(shutdown, "_flush_stdio", flushed)
    shutdown._last_line(done, "after {}s", (3,))
    logged.assert_called_once_with("after 3s", "error")
    assert flushed.called and done == [True]
    logged.side_effect = MemoryError
    with pytest.raises(MemoryError):
        shutdown._last_line(done, "after {}s", (3,))
    assert done == [True, True]


@pytest.fixture
def armed_agent(monkeypatch, reads):
    """What setup_signals() installs, over a pipe and a flag of the test's. The
    thread is at its first read, and held there while `go` is not set."""
    from fivenines_agent import agent as agent_module
    from fivenines_agent.signal_flag import SignalFlag

    ended = threading.Event()
    # Before the pipes are counted: it has one of its own.
    monkeypatch.setattr(agent_module, "exit_event", SignalFlag())
    pipes, make = [], os.pipe

    def pipe():
        pipes.append(make())
        return pipes[-1]

    reads.go.clear()
    monkeypatch.delenv("DRY_RUN", raising=False)
    monkeypatch.setattr(os, "pipe", pipe)
    monkeypatch.setattr(os, "_exit", lambda code: ended.set())
    _no_limit(monkeypatch)
    monkeypatch.setattr(shutdown, "log", MagicMock())
    with _handlers_put_back():
        agent_module.setup_signals()
        ((reader, writer),) = pipes
        # Past its look at the flag: one set before it would leave the pipe
        # unread, and full for the write below.
        reads.come.get(timeout=10)
        yield types.SimpleNamespace(
            writer=writer, ended=ended, handler=agent_module._on_exit_signal
        )
    # The thread ends, whatever the test found.
    reads.go.set()
    with contextlib.suppress(BlockingIOError):  # full still: it has ended then
        os.write(writer, bytes([signal.SIGTERM]))
    ended.wait(10)
    os.close(reader)
    os.close(writer)


@contextlib.contextmanager
def _handlers_put_back():
    signums = [signal.SIGTERM, signal.SIGINT]
    signums += [signal.SIGHUP] if hasattr(signal, "SIGHUP") else []
    before = [(signum, signal.getsignal(signum)) for signum in signums]
    try:
        yield
    finally:
        signal.set_wakeup_fd(-1)
        for signum, handler in before:
            signal.signal(signum, handler)


posix_only = pytest.mark.skipif(
    sys.platform == "win32", reason="a stop there sends no signal"
)
needs_a_pipe_that_never_waits = pytest.mark.skipif(
    sys.platform == "win32", reason="a write to a full pipe waits there"
)


# Value: protects=a stop whose number finds the pipe full of SIGHUP's still gets
# its limit; fails_when=the thread only looks for the number; why_new=found by a
# review, with a flood of SIGHUP and a main thread that holds the interpreter;
# seam=the thread is held until the pipe is full; no_claim=none.
@needs_a_pipe_that_never_waits
def test_a_stop_lost_in_a_full_pipe_is_still_bounded(armed_agent, reads):
    with pytest.raises(BlockingIOError):
        while True:
            os.write(armed_agent.writer, bytes([1]) * 4096)
    signal.raise_signal(signal.SIGTERM)
    assert not armed_agent.ended.is_set()
    reads.go.set()
    assert armed_agent.ended.wait(10)


# Value: protects=the other order: the thread has read all there was, the lost
# number's handler runs only then; fails_when=the handler writes nothing;
# why_new=as above; seam=the handler is called, with no signal behind it;
# no_claim=none.
@needs_a_pipe_that_never_waits
def test_a_handler_that_runs_after_the_pipe_was_emptied_wakes_the_thread(
    armed_agent, reads
):
    os.write(armed_agent.writer, bytes([1]))
    reads.go.set()
    # At its second read, with nothing left there.
    reads.come.get(timeout=10)
    assert not armed_agent.ended.is_set()
    armed_agent.handler(signal.SIGTERM, None)
    assert armed_agent.ended.wait(10)


def test_the_handler_never_writes_where_it_could_wait(monkeypatch):
    """Windows before Python 3.12: no such pipe, so nothing is written."""
    monkeypatch.delattr(os, "set_blocking", raising=False)
    monkeypatch.setattr(signal, "set_wakeup_fd", MagicMock())
    started = MagicMock()
    _starts_with(monkeypatch, started)
    assert shutdown.watch_stop(threading.Event()) is True
    written = MagicMock()
    monkeypatch.setattr(os, "write", written)
    shutdown.wake_watch()
    written.assert_not_called()
    _, (reader, _) = started.call_args.args
    (writer,) = signal.set_wakeup_fd.call_args.args
    os.close(reader)
    os.close(writer)


@pytest.mark.parametrize("error", [BlockingIOError, MemoryError])
def test_nothing_raised_by_the_wake_up_leaves_the_handler(monkeypatch, error):
    monkeypatch.setattr(shutdown, "_waker", 99)
    written = MagicMock(side_effect=error)
    monkeypatch.setattr(os, "write", written)
    shutdown.wake_watch()
    written.assert_called_once_with(99, b"\0")


def test_a_real_signal_reaches_the_thread(monkeypatch):
    """Whose handler does nothing here: the interpreter's own write is what
    the thread reads."""
    ended = threading.Event()
    pipes, make = [], os.pipe

    def pipe():
        pipes.append(make())
        return pipes[-1]

    monkeypatch.setattr(os, "pipe", pipe)
    monkeypatch.setattr(os, "_exit", lambda code: ended.set())
    monkeypatch.setattr(shutdown, "STOP_TIMEOUT", shutdown.LAST_LINE_TIMEOUT)
    monkeypatch.setattr(shutdown, "log", MagicMock())
    stop = threading.Event()
    before = signal.signal(signal.SIGTERM, lambda *_: None)
    try:
        assert shutdown.watch_stop(stop) is True
        signal.raise_signal(signal.SIGTERM)
        assert stop.wait(10) and ended.wait(10)
    finally:
        signal.set_wakeup_fd(-1)
        signal.signal(signal.SIGTERM, before)
    for fd in pipes[0]:
        os.close(fd)


def _open_descriptors():
    pipe = os.pipe()
    for fd in pipe:
        os.close(fd)
    return pipe


def test_no_memory_left_for_a_pipe_is_the_same(monkeypatch):
    monkeypatch.setattr(shutdown, "log", MagicMock())
    monkeypatch.setattr(os, "pipe", MagicMock(side_effect=MemoryError))
    assert shutdown.watch_stop(threading.Event()) is False


def test_no_descriptor_left_is_said_and_the_agent_goes_on(monkeypatch):
    logged = MagicMock()
    monkeypatch.setattr(shutdown, "log", logged)
    monkeypatch.setattr(os, "pipe", MagicMock(side_effect=OSError(24, "Too many")))
    assert shutdown.watch_stop(threading.Event()) is False
    logged.assert_called_once_with(
        "No thread to watch for the stop signal: [Errno 24] Too many", "error"
    )


@pytest.mark.parametrize("error", NO_THREAD, ids=["thread", "memory"])
def test_no_thread_left_is_said_and_nothing_stays_open(monkeypatch, error):
    """The handlers go in all the same. Without memory the thread may run after
    all, so its pipe is left to it."""
    from fivenines_agent import agent as agent_module

    monkeypatch.delenv("DRY_RUN", raising=False)
    logged = MagicMock()
    monkeypatch.setattr(shutdown, "log", logged)
    _starts_with(monkeypatch, MagicMock(side_effect=error))
    free, pipes, make = _open_descriptors(), [], os.pipe
    monkeypatch.setattr(os, "pipe", lambda: pipes.append(make()) or pipes[-1])
    with _handlers_put_back():
        agent_module.setup_signals()
        assert signal.getsignal(signal.SIGTERM) is agent_module._on_exit_signal
        # The interpreter writes to it no more.
        assert signal.set_wakeup_fd(-1) == -1
    if isinstance(error, MemoryError):
        for fd in pipes[0]:
            os.close(fd)  # raises when it is closed already
    # Both ends are closed: the same two numbers are free again.
    assert _open_descriptors() == free
    logged.assert_called_once_with(
        f"No thread to watch for the stop signal: {error}", "error"
    )


def test_off_the_main_thread_nothing_is_watched(monkeypatch):
    monkeypatch.setattr(shutdown, "log", MagicMock())
    answers = []
    thread = threading.Thread(
        target=lambda: answers.append(shutdown.watch_stop(threading.Event()))
    )
    thread.start()
    thread.join(10)
    assert answers == [False]


SPAWNS = {"Popen", "run", "call", "check_call", "check_output", "run_privileged"}
FORKS = {"preexec_fn", "extra_groups", "fork", "forkpty", "fork_exec", "pty"}
FORKS |= {"multiprocessing", "ProcessPoolExecutor", "spawnl", "spawnle", "spawnlp"}
FORKS |= {"spawnlpe", "spawnv", "spawnve", "spawnvp", "spawnvpe"}


def _words(node):
    """What a node names, in whatever way it does: x.fork, fork, f(fork=...),
    from os import fork [as x], getattr(os, "fork")."""
    if isinstance(node, ast.alias):
        return set(node.name.split("."))
    if isinstance(node, ast.Constant):
        return {node.value} if isinstance(node.value, str) else set()
    return {getattr(node, name, None) for name in ("attr", "arg", "id")}


@pytest.mark.parametrize(
    "line",
    [
        "os.fork()",
        "from os import fork",
        "from os import fork as copy",
        "fork()",
        "getattr(os, 'fork')()",
        "f(fork=1)",
    ],
)
def test_a_fork_is_found_however_it_is_named(line):
    assert "fork" in set().union(*(_words(node) for node in ast.walk(ast.parse(line))))


def test_nothing_else_in_the_agent_takes_the_signals_descriptor():
    """The process has one, and a child of a plain fork would write its own
    signals to it before its exec. subprocess uses one, and blocks no signal,
    as soon as it is given one of the four arguments below."""
    package = os.path.join(REPO_ROOT, "fivenines_agent")
    users, forks, of_the_shell = set(), [], set()

    def word_of(node):
        return getattr(node, "attr", None) or getattr(node, "id", None)

    for folder, _, names in os.walk(package):
        if folder == os.path.join(package, "shell"):
            # The remote shell's root side is a process of its own, which never
            # comes to watch_stop(). The agent loads this one of its files.
            names = ["systems.py"]
        for name in names:
            if not name.endswith(".py"):
                continue
            with open(os.path.join(folder, name), encoding="ascii") as f:
                tree = ast.parse(f.read())
            for node in ast.walk(tree):
                words = _words(node)
                # __main__.shell() is that other process.
                if isinstance(node, ast.ImportFrom) and name != "__main__.py":
                    if (node.module or "").startswith("fivenines_agent.shell"):
                        of_the_shell |= {node.module, *(x.name for x in node.names)}
                if "set_wakeup_fd" in words:
                    users.add(name)
                forks += [(name, word) for word in FORKS & words]
                if isinstance(node, ast.alias) and node.asname and node.name in SPAWNS:
                    forks.append((name, node.asname))  # not seen below
                # Two names other calls have too.
                if isinstance(node, ast.Call) and word_of(node.func) in SPAWNS:
                    # None: a dict's, which could hold them.
                    given = {one.arg for one in node.keywords}
                    forks += [(name, one) for one in given & {"user", "group", None}]
    assert users == {"shutdown.py"}
    assert of_the_shell == {"fivenines_agent.shell", "systems"}
    # run_privileged's, which hands its callers' arguments over: those are
    # looked at where it is called.
    assert forks == [("subprocess_utils.py", None)]


def _run_fresh(script, tmp_path):
    (tmp_path / "TOKEN").write_text("token\n")
    env = {**os.environ, "CONFIG_DIR": str(tmp_path)}
    env.pop("DRY_RUN", None)
    return subprocess.run(
        [sys.executable, "-c", script],
        capture_output=True,
        text=True,
        timeout=_SUBPROCESS_TIMEOUT,
        cwd=REPO_ROOT,
        env=env,
    )


# raise_signal on another thread: the main one is where the agent's is, in a
# call that does not end, and Windows takes it too.
_STOPPED = (
    "import signal, sys, threading, time\n"
    "from fivenines_agent import agent as agent_module, shutdown\n"
    "agent_module.setup_signals()\n"
    "said = []\n"
    "def say(word):\n"
    "    print(word, time.monotonic(), flush=True)\n"
    "def send(*signums):\n"
    "    for signum in signums:\n"
    "        say('signal' if said else 'first')\n"
    "        said.append(signum)\n"
    "        signal.raise_signal(signum)\n"
    "def later(seconds, *signums):\n"
    "    threading.Timer(seconds, send, signums).start()\n"
    "end = shutdown.os._exit\n"
    "def ended(code):\n"
    "    say('ended')\n"
    "    end(code)\n"
    "shutdown.os._exit = ended\n"
)


def _times(result, *words):
    """When the process said each word, the last time it did; `first` for the
    first signal."""
    said = [line.split() for line in result.stdout.splitlines()]
    at = {one[0]: float(one[1]) for one in said if one and one[0] in words}
    assert set(at) == set(words), result.stdout + result.stderr
    return [at[word] for word in words]


# Value: protects=#443: a loop that never looks at the stop signal still ends,
# with 0; fails_when=the limit counts from the shutdown, or a later signal ends
# it before its time; why_new=nothing bounded what comes before the shutdown;
# seam=the main thread waits for ever in one call; no_claim=a thread in D state,
# and that it is not late (the test with a clock of its own says that).
def test_a_loop_that_never_ends_cannot_hold_the_stop(tmp_path):
    result = _run_fresh(
        _STOPPED + "shutdown.STOP_TIMEOUT, shutdown.LAST_LINE_TIMEOUT = 24, 20\n"
        "later(0, signal.SIGTERM, signal.SIGINT)\n"
        "later(2, signal.SIGTERM)\n"
        "threading.Event().wait()\n",
        tmp_path,
    )
    assert result.returncode == 0, result.stderr
    assert "Still running 4s after the stop signal; exiting" in result.stdout
    first, ended = _times(result, "first", "ended")
    assert ended - first > 3.9


# Value: protects=the stop's limit ends a shutdown that hangs too; fails_when=
# the shutdown's own limit takes its place; why_new=two limits; seam=the
# shutdown's is made longer than the test; no_claim=that it gets no time more
# (the test with a clock of its own says that).
def test_the_stops_limit_ends_a_shutdown_that_hangs(tmp_path):
    result = _run_fresh(
        _STOPPED + "shutdown.STOP_TIMEOUT, shutdown.LAST_LINE_TIMEOUT = 21, 20\n"
        "later(0, signal.SIGTERM)\n"
        "assert agent_module.exit_event.wait(20)\n"
        "shutdown.arm_exit_deadline(0, timeout=300)\n"
        "threading.Event().wait()\n",
        tmp_path,
    )
    assert result.returncode == 0, result.stderr
    assert "Still running 1s after the stop signal" in result.stdout


# Value: protects=a stdout nobody reads does not hold the stop; fails_when=the
# line is written by the watching thread, or waited for without a limit;
# why_new=found by a review; seam=a stdout whose write blocks for ever;
# no_claim=a real full pipe.
def test_a_stdout_nobody_reads_does_not_hold_the_stop(tmp_path):
    script = (
        "import signal, sys, threading\n"
        "from fivenines_agent import agent as agent_module, shutdown\n"
        "class Blocked:\n"
        "    encoding, errors = 'utf-8', 'strict'\n"
        "    def write(self, text):\n"
        "        threading.Event().wait()\n"
        "    def flush(self):\n"
        "        threading.Event().wait()\n"
        "sys.stdout = Blocked()\n"
        "shutdown.STOP_TIMEOUT, shutdown.LAST_LINE_TIMEOUT = 2, 1\n"
        "agent_module.setup_signals()\n"
        "threading.Timer(0, signal.raise_signal, [signal.SIGTERM]).start()\n"
        "threading.Event().wait()\n"
    )
    # Still there, it would raise subprocess.TimeoutExpired.
    result = _run_fresh(script, tmp_path)
    assert result.returncode == 0, result.stderr


def test_the_watching_thread_does_not_hold_a_plain_exit(tmp_path):
    """An agent without its TOKEN file leaves by sys.exit(2), and the
    interpreter waits for every thread that is no daemon."""
    result = _run_fresh(_STOPPED + "sys.exit(2)\n", tmp_path)
    assert result.returncode == 2, result.stderr


# Value: protects=a stop asked after an error ended the loop never turns its 1
# into a 0 (WinSW and the updater read the code), through both limits;
# fails_when=the stop's limit always ends with 0; why_new=the stop has a limit
# of its own; seam=as above; no_claim=none.
@pytest.mark.parametrize("ends, limit", [("20.5", "300"), ("320", "1")])
def test_a_stop_after_an_error_keeps_its_code(tmp_path, ends, limit):
    result = _run_fresh(
        _STOPPED + f"shutdown.STOP_TIMEOUT = {ends}\n"
        "shutdown.LAST_LINE_TIMEOUT = 20\n"
        f"shutdown.arm_exit_deadline(1, timeout={limit})\n"
        "later(0.1, signal.SIGTERM)\n"
        "threading.Event().wait()\n",
        tmp_path,
    )
    assert result.returncode == 1, result.stderr
    assert "; exiting" in result.stdout


# Value: protects=a stop asked while the first config is awaited from a server
# that takes the connection and never answers ends at once, not after the whole
# ladder (41 s, #443); fails_when=the loop waits for the fetch, or goes on with
# its own, whatever the signal says; why_new=the wait was one call of up to
# 45 s; seam=a real server that is silent, a real Agent, an attempt cut to a
# second and the workers' joins to half a one; no_claim=which of the two
# threads fetches first, a name lookup that never ends.
def test_a_silent_server_does_not_hold_the_stop(tmp_path):
    script = (
        "import os, socket\n"
        "server = socket.create_server(('127.0.0.1', 0))\n"
        "os.environ['API_URL'] = f'localhost:{server.getsockname()[1]}'\n"
        "import threading, signal, time\n"
        "from unittest.mock import MagicMock, patch\n"
        "from fivenines_agent import agent as agent_module, shutdown, synchronizer\n"
        "shutdown.JOIN_TIMEOUT = 0.5\n"
        "synchronizer.REQUEST_OPTIONS_DEFAULTS['timeout'] = 1\n"
        "kept = []\n"
        "def stop():\n"
        "    kept.append(server.accept())\n"
        "    time.sleep(0.5)\n"
        "    print('asked', time.monotonic(), flush=True)\n"
        "    signal.raise_signal(signal.SIGTERM)\n"
        "threading.Thread(target=stop, daemon=True).start()\n"
        "end = os._exit\n"
        "def ended(code):\n"
        "    print('ended', time.monotonic(), flush=True)\n"
        "    end(code)\n"
        "os._exit = ended\n"
        "perms = MagicMock()\n"
        "perms.get_all.return_value = {}\n"
        "perms.get_reasons.return_value = {}\n"
        "with patch.object(agent_module, 'get_permissions', return_value=perms), \\\n"
        "     patch.object(agent_module, 'print_capabilities_banner'):\n"
        "    agent_module.Agent().run()\n"
    )
    result = _run_fresh(script, tmp_path)
    assert result.returncode == 0, result.stderr
    asked, ended = _times(result, "asked", "ended")
    # The attempt under way is all that is waited for: a second. The ladder's
    # own waits, 5 then 10 seconds, would make it more than 15.
    assert ended - asked < 14, result.stdout


# Value: protects=the process exits with its exit code even while a
# non-daemon thread the interpreter would join forever still runs (a pool
# thread on a child in uninterruptible sleep, MQTT's teardown);
# fails_when=the deadline is not a daemon, or does not end the process;
# why_new=nothing bounded the interpreter's own exit; seam=none, a real
# interpreter and a real stuck non-daemon thread; no_claim=a thread in D state.
def test_a_stuck_non_daemon_thread_cannot_hold_the_exit(tmp_path):
    script = (
        "import sys, threading\n"
        "from fivenines_agent import shutdown\n"
        "threading.Thread(target=threading.Event().wait).start()\n"
        "shutdown.arm_exit_deadline(1, timeout=0.5)\n"
        "sys.exit(1)\n"
    )
    result = _run_fresh(script, tmp_path)
    assert result.returncode == 1, result.stderr
    assert "Shutdown not finished after 0.5s; exiting with code 1" in result.stdout


# Value: protects=the hard deadline ends the process while stdout blocks
# (a write that never returns: a pipe nobody reads); fails_when=the deadline
# writes its line, or flushes, on its own thread before os._exit;
# why_new=the deadline used to log and flush first; seam=a stdout whose write
# blocks forever; no_claim=a real full pipe.
def test_the_deadline_exits_while_stdout_blocks(tmp_path):
    script = (
        "import sys, threading\n"
        "from fivenines_agent import shutdown\n"
        "class Blocked:\n"
        "    encoding = 'utf-8'\n"
        "    errors = 'strict'\n"
        "    def write(self, text):\n"
        "        threading.Event().wait()\n"
        "    def flush(self):\n"
        "        threading.Event().wait()\n"
        "sys.stdout = Blocked()\n"
        "shutdown.LAST_LINE_TIMEOUT = 0.2\n"
        "shutdown.arm_exit_deadline(3, timeout=0.2)\n"
        "threading.Event().wait()\n"
    )
    result = _run_fresh(script, tmp_path)
    assert result.returncode == 3, result.stderr


# Value: protects=a shutdown with nothing abandoned still ends through
# os._exit, never the interpreter's exit beside the daemon threads left
# running (a call_bounded worker on a stuck command) or its atexit joins;
# fails_when=_cleanup ends with sys.exit only; why_new=_cleanup used
# os._exit only when it abandoned a worker; seam=a non-daemon thread stands
# for an atexit join that never returns (concurrent.futures'); no_claim=the
# CPython abort itself (it needs a daemon thread holding stdout's lock).
def test_a_clean_cleanup_exits_without_the_interpreters_joins(tmp_path):
    script = (
        "import threading\n"
        "from fivenines_agent import agent as agent_module\n"
        "threading.Thread(target=threading.Event().wait).start()\n"
        "agent = agent_module.Agent.__new__(agent_module.Agent)\n"
        "agent.queue = []\n"
        "agent.synchronizer = None\n"
        "agent.log_uploader = None\n"
        "agent.image_inventory_uploader = None\n"
        "agent.apt_state_worker = None\n"
        "agent._cleanup(0)\n"
    )
    result = _run_fresh(script, tmp_path)
    assert result.returncode == 0, result.stderr
    assert "fivenines agent shutting down" in result.stdout
    # Ended by exit_now at once, not by the hard deadline.
    assert "Shutdown not finished" not in result.stdout


# Value: protects=#284/#287 end to end: _cleanup returns the error path's
# exit code 1 within its bound while the synchronizer is stuck in a send and
# the image inventory uploader in an extraction; fails_when=either worker is
# a non-daemon thread, or _cleanup joins it without the shared bound;
# why_new=the agent tests replace the workers with mocks; seam=the send and
# the build block on an Event that is never set; no_claim=a real slow-drip
# server (the stuck send stands for res.read()).
def test_cleanup_exits_while_the_workers_are_stuck(tmp_path):
    script = (
        "import sys, threading\n"
        "from unittest.mock import MagicMock\n"
        "from fivenines_agent import agent as agent_module, shutdown\n"
        "from fivenines_agent.docker_image_inventory import ImageInventoryUploader\n"
        "from fivenines_agent.synchronization_queue import SynchronizationQueue\n"
        "from fivenines_agent.synchronizer import Synchronizer\n"
        "shutdown.JOIN_TIMEOUT = 0.5\n"
        "stuck = threading.Event()\n"
        "in_send = threading.Event()\n"
        "in_build = threading.Event()\n"
        "def send(data):\n"
        "    in_send.set(); stuck.wait()\n"
        "def build(job):\n"
        "    in_build.set(); stuck.wait()\n"
        "agent = agent_module.Agent.__new__(agent_module.Agent)\n"
        "agent.queue = SynchronizationQueue(maxsize=10)\n"
        "agent.synchronizer = Synchronizer('token', agent.queue)\n"
        "agent.synchronizer._fetch_config_once = lambda: None\n"
        "agent.synchronizer.send_metrics = send\n"
        "agent.synchronizer.start()\n"
        "agent.queue.put(b'payload')\n"
        "agent.log_uploader = None\n"
        "agent.image_inventory_queue = SynchronizationQueue(maxsize=10)\n"
        "agent.image_inventory_uploader = ImageInventoryUploader(\n"
        "    agent.image_inventory_queue, build, MagicMock())\n"
        "agent.image_inventory_uploader.start()\n"
        "agent.image_inventory_queue.put({'digest': 'sha256:x'})\n"
        "assert in_send.wait(10) and in_build.wait(10)\n"
        "agent._cleanup(1)\n"
    )
    result = _run_fresh(script, tmp_path)
    assert result.returncode == 1, result.stderr
    assert (
        "Still running at shutdown, abandoned: synchronizer, ImageInventoryUploader"
        in result.stdout
    )
    # Abandoned at the join, not ended by the hard deadline.
    assert "Shutdown not finished" not in result.stdout


# Value: protects=the last round's payload is sent although the sender is busy
# with an earlier one when the shutdown begins, and the backlog is not;
# fails_when=the shutdown empties the queue, or the sender ends without a look
# at it; why_new=found by a review; seam=none, a real server and a real sender;
# which answers the earlier one only once the shutdown told the sender to stop;
# no_claim=a server that keeps the earlier one longer than JOIN_TIMEOUT, which
# is long here, as the request's own timeout is, for a slow machine's sake.
@pytest.mark.parametrize("ends", ["cleanup", "stdout nobody reads", "an error's lines"])
def test_the_last_rounds_payload_is_sent_by_a_busy_sender(tmp_path, ends):
    script = (
        f"ends = {ends!r}\n"
        "import gzip, os, threading, time\n"
        "from http.server import BaseHTTPRequestHandler, HTTPServer\n"
        "first = threading.Event()\n"
        "class Handler(BaseHTTPRequestHandler):\n"
        "    protocol_version = 'HTTP/1.1'\n"
        "    def do_POST(self):\n"
        "        size = int(self.headers['Content-Length'])\n"
        "        body = gzip.decompress(self.rfile.read(size)).decode()\n"
        "        print('got', body, flush=True)\n"
        "        if body != '1' and ends != 'cleanup':\n"
        "            os._exit(0)\n"
        "        first.set()\n"
        "        while body == '1' and not agent.synchronizer._stop_event.is_set():\n"
        "            time.sleep(0.01)\n"
        "        self.send_response(200)\n"
        "        self.send_header('Content-Length', '14')\n"
        "        self.end_headers()\n"
        "        self.wfile.write(b'{\"config\": {}}')\n"
        "    def log_message(self, *args):\n"
        "        pass\n"
        "server = HTTPServer(('127.0.0.1', 0), Handler)\n"
        "threading.Thread(target=server.serve_forever, daemon=True).start()\n"
        "os.environ['API_URL'] = f'localhost:{server.server_port}'\n"
        "from fivenines_agent import agent as agent_module, shutdown, synchronizer\n"
        "from fivenines_agent.synchronization_queue import SynchronizationQueue\n"
        "from fivenines_agent.synchronizer import QueuedPayload, Synchronizer\n"
        "synchronizer.REQUEST_OPTIONS_DEFAULTS['timeout'] = 40\n"
        "shutdown.JOIN_TIMEOUT, shutdown.EXIT_TIMEOUT = 30, 40\n"
        "agent = agent_module.Agent.__new__(agent_module.Agent)\n"
        "agent.queue = SynchronizationQueue(maxsize=10)\n"
        "agent.synchronizer = Synchronizer('token', agent.queue)\n"
        "agent.synchronizer._fetch_config_once = lambda: None\n"
        "agent.log_uploader = agent.image_inventory_uploader = None\n"
        "def put(number):\n"
        "    body = gzip.compress(str(number).encode())\n"
        "    agent.queue.put(QueuedPayload(body, time.monotonic()))\n"
        "put(1)\n"
        "agent.synchronizer.start()\n"
        "assert first.wait(30)\n"
        "put(2)\n"
        "put(3)\n"
        "if ends != 'cleanup':\n"
        "    agent_module.log = lambda *args: threading.Event().wait()\n"
        "if ends == 'an error\\'s lines':\n"
        "    agent.run()\n"  # no config at all: its first look at one raises
        "agent._cleanup(0)\n"
    )
    result = _run_fresh(script, tmp_path)
    assert result.returncode == 0, result.stderr
    got = [line for line in result.stdout.splitlines() if line.startswith("got ")]
    assert got == ["got 1", "got 3"], result.stdout


# Value: protects=a new host enrolled once: the server creates it, then gives its
# token in this one answer, and an install that keeps no MACHINE_ID would create
# it again; fails_when=a stop leaves before the answer is whole and its token
# saved, or asks a second time; why_new=found by a review (#443); seam=a real
# server, a real stop signal and the real loop, only the probes are stubs;
# no_claim=an answer that needs more than the 44 seconds a stop has.
@posix_only
def test_a_stop_lets_the_enrollment_under_way_end(tmp_path):
    own = str(uuid.UUID(int=1))
    script = (
        "import json, os, signal, threading, time\n"
        "from http.server import BaseHTTPRequestHandler, HTTPServer\n"
        "from unittest.mock import MagicMock, patch\n"
        f"answer = {{'config': {{'enabled': True}}, 'token': {own!r}}}\n"
        "body = json.dumps(answer).encode()\n"
        "class Handler(BaseHTTPRequestHandler):\n"
        "    def do_POST(self):\n"
        "        print('asked', flush=True)\n"
        "        self.rfile.read(int(self.headers['Content-Length']))\n"
        "        self.send_response(200)\n"
        "        self.send_header('Content-Length', str(len(body)))\n"
        "        self.end_headers()\n"
        "        ready.wait(20)\n"
        "        os.kill(os.getpid(), signal.SIGTERM)\n"
        "        for at in range(0, len(body), 10):\n"  # over 7 seconds
        "            time.sleep(7.5 / (len(body) // 10 + 1))\n"
        "            self.wfile.write(body[at : at + 10])\n"
        "    def log_message(self, *args):\n"
        "        pass\n"
        "server = HTTPServer(('127.0.0.1', 0), Handler)\n"
        "threading.Thread(target=server.serve_forever, daemon=True).start()\n"
        "os.environ['API_URL'] = f'localhost:{server.server_port}'\n"
        "from fivenines_agent import agent as agent_module\n"
        "ready = threading.Event()\n"
        "perms = MagicMock()\n"
        "perms.get_all.return_value = {}\n"
        "perms.get_reasons.return_value = {}\n"
        "with patch.object(agent_module, 'get_permissions', return_value=perms), \\\n"
        "     patch.object(agent_module, 'print_capabilities_banner'), \\\n"
        "     patch.object(agent_module, 'get_user_context', return_value={}):\n"
        "    agent = agent_module.Agent()\n"
        "    ready.set()\n"
        "    agent.run()\n"
    )
    result = _run_fresh(script, tmp_path)  # its TOKEN is no host's own
    assert result.returncode == 0, result.stderr
    assert result.stdout.count("asked") == 1
    assert (tmp_path / "TOKEN").read_text() == own


_ASKED = b"version=9.9.9\nretry=\n"


def _stopped_agent(folder, monkeypatch, asks, stopped=True):
    """An agent asked to stop, its loop over at the first look: its own
    shutdown, queue, sender and update request. `asks`: the update its config
    names. Not `stopped`, it makes one pass first, a disabled host's, and the
    stop comes in the wait at its end."""
    if shutdown._armed is not None:
        shutdown._armed.cancel()
    monkeypatch.setattr(shutdown, "_armed", None)
    monkeypatch.setattr(shutdown, "_decided", _NOT_DECIDED)
    monkeypatch.setattr(shutdown, "EXIT_TIMEOUT", 600)
    monkeypatch.setattr(agent_module, "dry_run", lambda: False)
    monkeypatch.setattr(agent_module, "systemd_watchdog", None)

    class Flag(agent_module.SignalFlag):
        def wait(self, timeout):
            self.set()
            return True

    stop = Flag()
    if stopped:
        stop.set()
    monkeypatch.setattr(agent_module, "exit_event", stop)

    def _exit(code):
        sys.setprofile(None)
        raise _Exited(code)

    def _flush_stdio():
        pass

    monkeypatch.setattr(shutdown, "os", types.SimpleNamespace(_exit=_exit))
    monkeypatch.setattr(shutdown, "_flush_stdio", _flush_stdio)
    agent = Agent.__new__(Agent)
    agent.queue = SynchronizationQueue(maxsize=5)
    agent.log_uploader = agent.image_inventory_uploader = None
    agent.uptime_checks = agent.node_exporters = agent.health_records = None
    agent.static_data = {}
    agent._handle_sighup_refresh = lambda: None
    agent._apply_config_driven_refresh = lambda config: None
    agent.update_request = agent_update.UpdateRequest(
        "1.0.0", str(folder), stopping=stop.is_set
    )
    agent.synchronizer = Synchronizer(
        str(uuid.UUID(int=1)),
        agent.queue,
        {},
        stopping=stop.is_set,
        before_install=agent.update_request.withdraw,
    )
    agent.synchronizer.config.update(enabled=False, agent_update=asks)
    return agent


def _ends(agent):
    with pytest.raises(_Exited) as ended:
        agent.run()
    return ended.value.args[0]


def _answered_at(folder, monkeypatch, on_disk, asks, answer, error, answer_at):
    """One whole pass, stop and shutdown, the server's last answer installed as
    the `answer_at`th call of the main thread begins, or at the first later one
    that finds the config's lock free. What another process then reads (None: no
    file), and that call, None when there are fewer."""
    folder.mkdir()
    file = folder / agent_update.REQUEST_FILE
    if on_disk is not None:
        file.write_bytes(on_disk)
    agent = _stopped_agent(folder, monkeypatch, asks, stopped=False)
    sync = agent.synchronizer
    monkeypatch.setattr(sync, "_fetch_config_once", lambda **_kwargs: None)
    if error:
        monkeypatch.setattr(sync, "finish_enrollment", None)  # not callable
    # Locks of C: these waits are no calls the main thread could be in.
    asked, installed = threading.Lock(), threading.Lock()
    asked.acquire(), installed.acquire()
    answered = {"config": {"enabled": False, "agent_update": answer}}

    def post(_endpoint, _data, **_kwargs):
        return answered if threading.current_thread() is sender else None

    def send():
        with asked:
            sync.send_metrics({"a round": 1})
        installed.release()

    monkeypatch.setattr(sync, "_post", post)
    sender = threading.Thread(target=send)
    count, came_in = [0], []

    def profile(frame, event, arg):
        if event not in ("call", "c_call") or arg is sys.setprofile:
            return
        count[0] += 1
        if came_in or count[0] < answer_at or sync.config_lock.locked():
            return
        came_in.append(frame.f_code.co_name if event == "call" else arg.__name__)
        asked.release()
        assert installed.acquire(timeout=20)

    sync.start()
    sender.start()
    gc.disable()  # the flags of earlier passes close their pipes in a collection
    sys.setprofile(profile)
    try:
        code = _ends(agent)
    finally:
        sys.setprofile(None)
        gc.enable()
    assert code == (1 if error else 0)
    names = os.listdir(folder)
    assert names in ([], [agent_update.REQUEST_FILE])
    found = file.read_bytes() if names else None
    if not came_in:
        asked.release()
    sender.join(20)
    sync.join(20)
    return found, came_in[0] if came_in else None


# Value: protects=whenever the agent ends, the request on disk is one that the
# last config installed asks for, whichever answer brought it; fails_when=a config is installed before the request it withdraws goes, or
# the loop writes one for a config that is no longer the installed one; why_new=four reviews
# (#443) each found one more moment an answer can come in; seam=the calls are the
# main thread's, from the top of a pass to the exit's own, counted as
# sys.setprofile tells of them; the answer goes through the sender's real step on
# another thread; no_claim=a file that cannot be removed.
@pytest.mark.parametrize("error", [False, True], ids=["a stop", "an error in a stop"])
@pytest.mark.parametrize(
    "on_disk, asks, answer",
    [
        (_ASKED, "9.9.9", None),
        (None, "9.9.9", None),
        (_ASKED, "9.9.9", "9.9.9"),
        (_ASKED, "9.9.9", "9.9.10"),
        (None, None, "9.9.9"),
    ],
    ids=[
        "withdrawn",
        "asked for, then withdrawn",
        "still asked for",
        "another asked for",
        "a first one asked for",
    ],
)
def test_the_request_is_the_last_configs_whichever_call_its_answer_comes_in(
    tmp_path, monkeypatch, on_disk, asks, answer, error
):
    def update(version):
        return version and {"version": version}

    stays = on_disk == _ASKED and answer == "9.9.9"
    wanted = answer and f"version={answer}\nretry=\n".encode()
    wrong, calls, written, shorter = [], [], 0, 0
    # Where the sender is meanwhile makes a pass a few calls longer or shorter:
    # the end is where several have no such call.
    while shorter < 5:
        found, came_in = _answered_at(
            tmp_path / f"{len(calls)}.{shorter}",
            monkeypatch,
            on_disk,
            update(asks),
            update(answer),
            error,
            len(calls) + 1,
        )
        if came_in is None:
            shorter += 1
            continue
        shorter = 0
        calls.append(came_in)
        written += found is not None
        if found != wanted and (found is not None or stays):
            wrong.append((found, came_in, len(calls)))
    assert wrong == []
    # To the exit's own calls, the last three: nothing is left outside.
    assert calls[-1] in ("exit_now", "_flush_stdio", "_exit")
    assert len(calls) > 150
    # The next agent writes the one that comes after the stop.
    assert (0 < written < len(calls)) is (answer is not None and not stays)


def test_only_a_stop_waits_for_the_first_answer(tmp_path, monkeypatch):
    agent = _stopped_agent(tmp_path, monkeypatch, None, stopped=False)
    (tmp_path / agent_update.REQUEST_FILE).write_bytes(_ASKED)
    monkeypatch.setattr(agent, "_handle_sighup_refresh", None)  # not callable
    agent.synchronizer._fetch_config_once = lambda: None
    agent.synchronizer.start()
    assert _ends(agent) == 1
    assert (tmp_path / agent_update.REQUEST_FILE).read_bytes() == _ASKED


# What finish_enrollment and Thread.join (Python 3.11 and 3.13) wait in.
_WAITS = ("acquire", "_wait_for_tstate_lock", "join")


def _token_answered_at(folder, monkeypatch, first, answer_at):
    """One whole shutdown with the sender in a request, its answer, which brings
    a token, sent as the `answer_at`th call begins; at the wait for the sender at
    the latest, and then a moment into it. The token on disk at the exit, and
    whether the answer waited for that."""
    folder.mkdir()
    monkeypatch.setenv("CONFIG_DIR", str(folder))
    file = folder / "TOKEN"
    file.write_text("the one it came with")
    agent = _stopped_agent(folder, monkeypatch, None)
    sync = agent.synchronizer
    asked, answers = threading.Event(), threading.Event()
    if first:
        sync.token = "an enrollment token"
        sync.config["enabled"] = None
        sync.stopping = lambda: False  # its first fetch began before the stop
        waits = Synchronizer.finish_enrollment.__code__
    else:
        sync._fetch_config_once = lambda: None
        agent.queue.put({"round": 1})
        waits = threading.Thread.join.__code__

    def post(_endpoint, _data, **_kwargs):
        asked.set()
        assert answers.wait(20)
        return {"config": {"enabled": True}, "token": str(uuid.UUID(int=2))}

    sync._post = post
    count, timers = [0], []

    def profile(frame, event, arg):
        if event not in ("call", "c_call"):
            return
        count[0] += 1
        if count[0] == answer_at:
            answers.set()
        caller = frame if event == "c_call" else frame.f_back
        called = frame.f_code.co_name if event == "call" else arg.__name__
        at_the_wait = caller.f_code is waits and called in _WAITS
        if at_the_wait and not timers and not answers.is_set():
            timers.append(threading.Timer(0.3, answers.set))
            timers[0].start()

    sync.start()
    assert asked.wait(20)
    gc.disable()  # the flags of earlier passes close their pipes in a collection
    sys.setprofile(profile)
    try:
        assert _ends(agent) == 0
    finally:
        sys.setprofile(None)
        gc.enable()
    saved = file.read_text()
    sync.join(20)
    return saved, bool(timers)


# Value: protects=a token the server gives while the agent stops is kept: the
# first one, which makes the enrollment good, and one that replaces it;
# fails_when=the exit does not wait for the sender that saves it; why_new=the
# mirror of the update request's test (#443); seam=the calls are the
# shutdown's own, up to its wait for the sender; the answer is the test's;
# no_claim=an answer after that wait: 45 seconds for a first token, more than a
# stop has, and JOIN_TIMEOUT for another, which the server gives again to the
# token it replaces.
@pytest.mark.parametrize("first", [True, False], ids=["a first one", "another"])
def test_a_token_is_on_disk_whichever_call_its_answer_comes_in(
    tmp_path, monkeypatch, first
):
    answer_at, last = 0, False
    while not last:
        answer_at += 1
        saved, last = _token_answered_at(
            tmp_path / str(answer_at), monkeypatch, first, answer_at
        )
        assert saved == str(uuid.UUID(int=2)), answer_at
    assert answer_at > 10


def _stopped_by_a_signal(tmp_path, asks, last, before_run=""):
    """A real agent stopped while its last payload is sent, that one's answer
    given once the loop has ended. The agent's end, and what another program
    reads then, in `read`. `asks`, `last`: the update that the first answer and
    the last one ask for."""
    script = (
        "import gzip, json, os, signal, sys, threading, time\n"
        "from http.server import BaseHTTPRequestHandler, HTTPServer\n"
        "from unittest.mock import MagicMock, patch\n"
        "answer_once, change = lambda: None, lambda answer: answer\n"
        f"asks, last = {asks!r}, {last!r}\n"
        "class Handler(BaseHTTPRequestHandler):\n"
        "    protocol_version = 'HTTP/1.1'\n"
        "    def do_POST(self):\n"
        "        size = int(self.headers['Content-Length'])\n"
        "        sent = json.loads(gzip.decompress(self.rfile.read(size)))\n"
        "        update = asks if sent.get('get_config') else last\n"
        "        if not sent.get('get_config'):\n"
        "            there = os.path.exists(agent.update_request.path)\n"
        "            print('round, request there:', there, file=sys.__stdout__, flush=True)\n"
        "            os.kill(os.getpid(), signal.SIGTERM)\n"
        "            while not agent.synchronizer._stop_event.is_set():\n"
        "                time.sleep(0.01)\n"  # the loop has ended
        "            answer_once()\n"
        "        answer = {'config': {'enabled': True, 'agent_update': update}}\n"
        "        if not sent.get('get_config'):\n"
        "            answer = change(answer)\n"
        "        body = json.dumps(answer).encode()\n"
        "        self.send_response(200)\n"
        "        self.send_header('Content-Length', str(len(body)))\n"
        "        self.end_headers()\n"
        "        self.wfile.write(body)\n"
        "    def log_message(self, *args):\n"
        "        pass\n"
        "server = HTTPServer(('127.0.0.1', 0), Handler)\n"
        "os.environ['API_URL'] = f'localhost:{server.server_port}'\n"
        "from fivenines_agent import agent as agent_module, shutdown\n"
        "shutdown.JOIN_TIMEOUT, shutdown.EXIT_TIMEOUT = 30, 40\n"
        "perms = MagicMock()\n"
        "perms.get_all.return_value = {}\n"
        "perms.get_reasons.return_value = {}\n"
        "perms.refresh_due.return_value = False\n"
        "with patch.object(agent_module, 'get_permissions', return_value=perms), \\\n"
        "     patch.object(agent_module, 'print_capabilities_banner'), \\\n"
        "     patch.object(agent_module, 'get_user_context', return_value={}), \\\n"
        "     patch.object(agent_module.Agent, '_collect_metrics'):\n"
        "    agent = agent_module.Agent()\n"
        f"{before_run}"
        "    threading.Thread(target=server.serve_forever, daemon=True).start()\n"
        "    agent.run()\n"
    )
    # The agent, then another program, the moment the agent has ended.
    both = (
        "import subprocess, sys\n"
        f"ended = subprocess.run([sys.executable, '-c', {script!r}])\n"
        f"with open({str(tmp_path / 'read')!r}, 'wb') as read:\n"
        f"    subprocess.run(['cat', {str(tmp_path / 'update_request')!r}], stdout=read)\n"
        "sys.exit(ended.returncode)\n"
    )
    result = _run_fresh(both, tmp_path)
    assert f"round, request there: {asks is not None}" in result.stdout
    return result


# Value: protects=what another process reads right after the agent has ended is what the server asks for last; fails_when=
# the answer to the last round's payload is not looked at; why_new=found by a
# review (#443); seam=a real server, a real stop signal, the real loop and
# sender, and another program that reads; only the probes and the round's
# metrics are stubs; no_claim=the updater's own reading of the file.
@posix_only
@pytest.mark.parametrize(
    "asks, last, left",
    [
        ({"version": "9.9.9"}, None, b""),
        ({"version": "9.9.9"}, {"version": "9.9.9"}, _ASKED),
        ({"version": "9.9.9"}, {"version": "9.9.10"}, b""),
        (None, {"version": "9.9.9"}, b""),
    ],
    ids=["withdrawn", "still asked for", "another asked for", "a first one asked for"],
)
def test_another_program_reads_no_request_the_last_answer_withdrew(
    tmp_path, asks, last, left
):
    result = _stopped_by_a_signal(tmp_path, asks, last)
    assert result.returncode == 0, result.stderr
    assert (tmp_path / "read").read_bytes() == left


# Value: protects=a request withdrawn while something holds the shutdown up is
# gone, whatever that is: a disk that stdout is on or a pipe nobody reads, another
# worker, MQTT's teardown, where paho waits for its threads, one broker after the
# other; fails_when=it is removed by a look of the main thread's, which comes too
# early or not at all; why_new=found by a review (#443), three times; seam=as
# above, the answer held until the main thread is seen in that wait, after it gave
# up on the sender; the pipe is real; the limits are shorter; no_claim=an answer
# that comes once the process has ended.
@posix_only
@pytest.mark.parametrize(
    "held_by, function",
    [
        ("a pipe nobody reads, at its flush", "_flush_stdio"),
        ("a pipe nobody reads, at a line", "write_line"),
        ("another worker", "join_all"),
        ("MQTT", "wait"),
    ],
)
def test_a_request_withdrawn_while_the_shutdown_is_held_up_is_gone(
    tmp_path, held_by, function
):
    held_up = (
        "    shutdown.JOIN_TIMEOUT, shutdown.EXIT_TIMEOUT = 0.5, 4\n"
        "    def answer_once():\n"
        "        main, where = threading.main_thread().ident, []\n"
        f"        while {function!r} not in where or agent.synchronizer.joined:\n"
        "            time.sleep(0.01)\n"
        "            frame, where = sys._current_frames()[main], []\n"
        "            while frame:\n"
        "                where.append(frame.f_code.co_name)\n"
        "                frame = frame.f_back\n"
        "        print('answered', file=sys.__stdout__, flush=True)\n"
        # Whether the wait for the sender is still to come, or under way.
        "    agent.synchronizer.joined, join = True, agent.synchronizer.join\n"
        "    def joined(timeout):\n"
        "        join(timeout)\n"
        "        agent.synchronizer.joined = False\n"
        "    agent.synchronizer.join = joined\n"
    )
    if held_by.startswith("a pipe"):
        held_up += _FULL_PIPE
    if held_by.endswith("flush"):
        held_up += "    sys.stdout = open(write, 'w')\n"
    elif held_by.endswith("line"):
        held_up += (  # the one that names the sender it gave up on
            "    line = agent_module.log\n"
            "    def log(text, *level):\n"
            "        if 'Still running' in text:\n"
            "            sys.stdout = open(write, 'w', buffering=1)\n"
            "        line(text, *level)\n"
            "    agent_module.log = log\n"
        )
    elif held_by == "another worker":
        held_up += (
            "    agent.apt_state_worker = worker = MagicMock()\n"
            "    worker.join = lambda timeout: time.sleep(60)\n"
        )
    else:
        held_up += "    agent_module.shutdown_mqtt = threading.Event().wait\n"
    result = _stopped_by_a_signal(tmp_path, {"version": "9.9.9"}, None, held_up)
    assert result.returncode == 0, result.stderr
    assert "answered" in result.stdout
    assert (tmp_path / "read").read_bytes() == b""


_FULL_PIPE = (
    "    read, write = os.pipe()\n"
    "    os.set_blocking(write, False)\n"
    "    try:\n"
    "        while True:\n"
    "            os.write(write, bytes(512))\n"
    "    except BlockingIOError:\n"
    "        os.set_blocking(write, True)\n"
)

# What fails, for the lines that say so.
_REFUSED = (
    "    from fivenines_agent import synchronizer as sync_module\n"
    "    def refused(*_args, **_kwargs):\n"
    "        raise {}\n"
    "    {} = refused\n"
)
_NOT_SAVED = _REFUSED.format("{}", "sync_module.replace_file")
_NEW_TOKEN = str(uuid.UUID(int=2))


# Value: protects=all that an answer brings is done, its token on disk, whichever
# of its lines a stdout nobody reads holds the sender in;
# fails_when=a line is written before that; why_new=found by a review (#443);
# seam=a real server, stop, limit (a shorter one) and full pipe, which takes the
# place of stdout at that line; no_claim=the lines of an attempt that failed.
@posix_only
def test_what_an_answer_brings_is_on_disk_before_any_line_of_it(tmp_path):
    odd = "answer['config']['request_options'] = {'timeout': 99}"
    cases = {
        # A part of the line: what else the answer holds, what fails before.
        "Token swapped": ("", ""),
        "Sync time": ("", ""),
        "outside the token alphabet": ("answer['token'] = 'a b'", ""),
        "Permission denied writing": ("", _NOT_SAVED.format("PermissionError")),
        "Error saving token": ("", _NOT_SAVED.format("OSError(28, 'full')")),
        "before_install: KeyError": (
            "",
            _REFUSED.format("KeyError", "agent.synchronizer.before_install"),
        ),
        "request_options has": (odd, ""),
        "request_options is not": ("answer['config']['request_options'] = 0", ""),
        "ignoring the server's": ("answer['config']['agent_update'] = 'odd'", ""),
        "cannot remove": (
            "",
            _REFUSED.format("PermissionError", "agent_module.os.unlink"),
        ),
    }

    def ended(number, line):
        more, before = cases[line]
        folder = tmp_path / str(number)
        folder.mkdir()
        script = (
            "    shutdown.JOIN_TIMEOUT, shutdown.EXIT_TIMEOUT = 30, 2\n"
            "    def change(answer):\n"
            f"        answer['token'] = {_NEW_TOKEN!r}\n"
            f"        {more or 'pass'}\n"
            "        return answer\n"
            + _FULL_PIPE
            + "    os.environ['LOG_LEVEL'] = 'debug'\n"
            "    class Stdout:\n"
            "        def write(self, text):\n"
            f"            if {line!r} in text and agent.synchronizer._stop_event.is_set():\n"
            "                print('held', file=sys.__stdout__, flush=True)\n"
            "                sys.stdout = open(write, 'w', buffering=1)\n"
            "                sys.stdout.write(text + '\\n')\n"
            "        def flush(self):\n"
            "            pass\n"
            "    sys.stdout = Stdout()\n" + before
        )
        result = _stopped_by_a_signal(folder, {"version": "9.9.9"}, None, script)
        assert result.returncode == 0, result.stderr
        assert "held" in result.stdout, (line, result.stdout)
        token = (folder / "TOKEN").read_text() == _NEW_TOKEN
        return token, not (folder / agent_update.REQUEST_FILE).exists()

    with ThreadPoolExecutor(5) as pool:
        found = dict(zip(cases, pool.map(ended, range(len(cases)), cases)))
    kept = {
        "outside the token alphabet": (False, True),
        "Permission denied writing": (False, True),
        "Error saving token": (False, True),
        "before_install: KeyError": (True, False),
        "cannot remove": (True, False),
    }
    assert found == {line: kept.get(line, (True, True)) for line in cases}


# Value: protects=#284's second case: an exception in Agent.__init__ after
# the synchronizer started ends the process with exit code 1 instead of a
# live process that never exits; fails_when=the synchronizer (or an uploader)
# is a non-daemon thread; why_new=no test raised in __init__ after a thread
# started; seam=the startup config fetch blocks, the package state worker's
# constructor raises; no_claim=which constructor raises on a real host.
def test_an_error_in_agent_init_after_the_threads_start_exits_non_zero(tmp_path):
    script = (
        "import threading\n"
        "from unittest.mock import MagicMock, patch\n"
        "from fivenines_agent import agent as agent_module\n"
        "from fivenines_agent.synchronizer import Synchronizer\n"
        "fetching = threading.Event()\n"
        "def fetch(self):\n"
        "    fetching.set(); threading.Event().wait()\n"
        "def broken(*args, **kwargs):\n"
        "    assert fetching.wait(10)\n"
        "    raise RuntimeError('worker setup failed')\n"
        "perms = MagicMock()\n"
        "perms.get_all.return_value = {}\n"
        "perms.get_reasons.return_value = {}\n"
        "with patch.object(agent_module, 'setup_signals'), \\\n"
        "     patch.object(agent_module, 'get_permissions', return_value=perms), \\\n"
        "     patch.object(agent_module, 'print_capabilities_banner'), \\\n"
        "     patch.object(agent_module, 'get_user_context', return_value={}), \\\n"
        "     patch.object(agent_module, 'get_machine_id', return_value='m'), \\\n"
        "     patch.object(agent_module, 'PackageStateWorker', broken), \\\n"
        "     patch.object(agent_module, 'WindowsUpdateWorker', broken), \\\n"
        "     patch.object(Synchronizer, '_fetch_config_once', fetch):\n"
        "    agent_module.Agent()\n"
    )
    result = _run_fresh(script, tmp_path)
    assert result.returncode == 1
    assert "RuntimeError: worker setup failed" in result.stderr


@pytest.mark.parametrize(
    "factory",
    [
        lambda: Synchronizer("token", MagicMock()),
        lambda: LogUploader(MagicMock(), MagicMock(), MagicMock()),
        lambda: ImageInventoryUploader(MagicMock(), MagicMock(), MagicMock()),
    ],
    ids=["synchronizer", "log_uploader", "image_inventory_uploader"],
)
def test_every_worker_the_agent_starts_is_a_named_daemon(factory):
    worker = factory()
    assert worker.daemon is True
    assert not worker.name.startswith("Thread-")
