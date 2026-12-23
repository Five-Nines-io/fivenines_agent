"""The agent's exit is bounded (#284, #287).

The unit tests drive fivenines_agent.shutdown directly. The fresh-interpreter
tests are the claim itself: a process whose worker threads are stuck still
exits, with the exit code the agent chose, because only a real interpreter
joins its non-daemon threads at exit.
"""

import os
import subprocess
import sys
import threading
import time
import types
from unittest.mock import MagicMock

import pytest

from fivenines_agent import shutdown
from fivenines_agent.docker_image_inventory import ImageInventoryUploader
from fivenines_agent.log_uploader import LogUploader
from fivenines_agent.synchronizer import Synchronizer

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# A fresh interpreter takes a moment to import the agent: generous, and still
# far below "never exits".
_SUBPROCESS_TIMEOUT = 60


@pytest.fixture(autouse=True)
def _fresh_deadline(monkeypatch):
    """Each test arms its own deadline; one left armed is cancelled before the
    test's patches of shutdown.os are undone, so it can never reach the real
    os._exit and end the test run."""
    monkeypatch.setattr(shutdown, "_armed", None)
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


def test_the_exit_deadline_exits_when_no_thread_can_log_its_line(monkeypatch):
    calls = []

    def no_thread(*args, **kwargs):
        raise RuntimeError("can't start new thread")

    monkeypatch.setattr(shutdown, "os", types.SimpleNamespace(_exit=calls.append))
    monkeypatch.setattr(shutdown.threading, "Thread", no_thread)
    shutdown._deadline_passed(2, 9)
    assert calls == [2]


def test_a_deadline_that_cannot_start_is_logged_and_the_shutdown_goes_on(
    monkeypatch,
):
    """Out of threads (a pids limit): no deadline, never an exception out of
    _cleanup before the workers are stopped."""

    def refused(self):
        raise RuntimeError("can't start new thread")

    logged = MagicMock()
    monkeypatch.setattr(shutdown, "log", logged)
    monkeypatch.setattr(threading.Timer, "start", refused)
    assert shutdown.arm_exit_deadline(1) is None
    logged.assert_called_once_with(
        "Shutdown has no exit deadline: can't start new thread", "error"
    )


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
    assert first.args == (1, 600)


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
