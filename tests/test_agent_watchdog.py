"""Tests for optional systemd-watchdog support in agent.run()."""

import gzip
import json
import sys
import time
from unittest.mock import MagicMock, patch

import pytest

# Mock libvirt before any fivenines_agent imports that transitively need it
sys.modules.setdefault("libvirt", MagicMock())

import fivenines_agent.agent as agent_module  # noqa: E402
from fivenines_agent.agent import Agent  # noqa: E402
from fivenines_agent.synchronizer import QueuedPayload  # noqa: E402


def make_agent():
    """Create an Agent-like object without __init__ side effects."""
    agent = Agent.__new__(Agent)
    agent.config = {"enabled": True, "interval": 60}
    agent.synchronizer = MagicMock()
    agent.log_uploader = None
    agent.image_inventory_uploader = None
    agent.permissions = MagicMock()
    agent.permissions.get_all.return_value = {}
    agent.permissions.refresh_due.return_value = False
    # Everything landing in the payload must be JSON-serializable.
    agent.permissions.get_reasons.return_value = {}
    agent._last_recheck_token = agent_module._RECHECK_UNSET
    agent._systemd_force_resend = False
    agent.queue = MagicMock()
    agent.static_data = {"version": "test"}
    agent._telemetry = {}
    return agent


@patch("fivenines_agent.agent.dry_run", return_value=True)
@patch("fivenines_agent.agent.collect_metrics")
@patch("fivenines_agent.agent.packages_sync")
def test_run_with_watchdog_none(mock_ps, mock_cm, mock_dr):
    """When systemd_watchdog is None, agent.run() works without calling watchdog."""
    agent = make_agent()
    agent.config = {"enabled": True, "interval": 60}
    agent.synchronizer.get_config.return_value = agent.config

    original = agent_module.systemd_watchdog
    try:
        agent_module.systemd_watchdog = None
        agent_module.exit_event.clear()
        with pytest.raises(SystemExit) as exc_info:
            agent.run()
        assert exc_info.value.code == 0
    finally:
        agent_module.systemd_watchdog = original


@patch("fivenines_agent.agent.dry_run", return_value=True)
@patch("fivenines_agent.agent.collect_metrics")
@patch("fivenines_agent.agent.packages_sync")
def test_run_with_watchdog_present(mock_ps, mock_cm, mock_dr):
    """When systemd_watchdog is available, agent.run() calls wd.ready() and wd.notify()."""
    agent = make_agent()
    agent.config = {"enabled": True, "interval": 60}
    agent.synchronizer.get_config.return_value = agent.config

    mock_wd_module = MagicMock()
    mock_wd_instance = MagicMock()
    mock_wd_module.watchdog.return_value = mock_wd_instance

    original = agent_module.systemd_watchdog
    try:
        agent_module.systemd_watchdog = mock_wd_module
        agent_module.exit_event.clear()
        with pytest.raises(SystemExit) as exc_info:
            agent.run()
        assert exc_info.value.code == 0

        mock_wd_module.watchdog.assert_called_once()
        mock_wd_instance.ready.assert_called_once()
        mock_wd_instance.notify.assert_called()
    finally:
        agent_module.systemd_watchdog = original


@patch("fivenines_agent.agent.systemd_inventory_sync", return_value=True)
@patch("fivenines_agent.agent.dry_run", return_value=False)
@patch("fivenines_agent.agent.collect_metrics")
@patch("fivenines_agent.agent.packages_sync")
def test_run_enqueues_precompressed_payload(mock_ps, mock_cm, mock_dr, mock_sis):
    """The metric payload is gzip-compressed at enqueue time (small blobs in
    the outage buffer, not full object graphs) and round-trips to JSON. It is
    queued with its tick's start, taken BEFORE any collector reads the clock:
    every age in the payload is taken after it, so the wait reported from it
    makes an age read older than it is, not fresher (#246)."""
    import gzip
    import itertools
    import json

    agent = make_agent()
    agent.config = {"enabled": True, "interval": 60}
    agent.synchronizer.get_config.return_value = agent.config
    agent._systemd_force_resend = False
    # Everything landing in the payload must be JSON-serializable.
    agent.permissions.get_reasons.return_value = {}

    def stop_loop(_start):
        agent_module.exit_event.set()

    agent._wait_interval = stop_loop
    # A clock that moves on every read: each stamp is strictly ordered.
    ticks = itertools.count(1000.0)
    # Value: protects=the stamp is the tick's start, before any collector
    # reads the clock, as the contract fixtures name it; fails_when=the payload
    # is queued with a stamp taken during or after the collection (its end, or
    # the enqueue), which makes an age read fresher than it is;
    # why_new=synchronizer tests feed literal waiting_since values, no other
    # agent test checks where the stamp is taken; seam=none; no_claim=reads of
    # the clock before the tick's start (none in the loop today).
    collected_at = []
    mock_cm.side_effect = lambda *args, **kwargs: collected_at.append(time.monotonic())

    original = agent_module.systemd_watchdog
    try:
        agent_module.systemd_watchdog = None
        agent_module.exit_event.clear()
        with patch.object(agent_module.time, "monotonic", lambda: next(ticks)):
            with pytest.raises(SystemExit):
                agent.run()
    finally:
        agent_module.systemd_watchdog = original

    # One enqueue from the loop, then the shutdown sentinel from _cleanup.
    payload_calls = [c for c in agent.queue.put.call_args_list if c.args[0] is not None]
    assert len(payload_calls) == 1
    queued = payload_calls[0].args[0]
    assert isinstance(queued, QueuedPayload)
    assert len(collected_at) == 1
    assert queued.waiting_since < collected_at[0]
    blob = queued.body
    assert isinstance(blob, bytes)
    decoded = json.loads(gzip.decompress(blob).decode("utf-8"))
    assert decoded["version"] == "test"
    assert "ts" in decoded and "running_time" in decoded


@patch("fivenines_agent.agent.systemd_inventory_sync", return_value=True)
@patch("fivenines_agent.agent.dry_run", return_value=False)
@patch("fivenines_agent.agent.collect_metrics")
@patch("fivenines_agent.agent.packages_sync")
def test_run_dumps_payload_only_at_debug_level(
    mock_ps, mock_cm, mock_dr, mock_sis, capsys
):
    """The per-tick pretty-printed payload dump (json.dumps, indent=2) is gated
    on debug_enabled(): emitted at debug level, skipped at the default level
    (where it would burn CPU building a message log() then discards)."""
    agent = make_agent()
    agent.config = {"enabled": True, "interval": 60}
    agent.synchronizer.get_config.return_value = agent.config
    agent._systemd_force_resend = False
    agent.permissions.get_reasons.return_value = {}

    def stop_loop(_start):
        agent_module.exit_event.set()

    agent._wait_interval = stop_loop

    original = agent_module.systemd_watchdog
    try:
        agent_module.systemd_watchdog = None
        agent_module.exit_event.clear()
        with patch("fivenines_agent.debug.log_level", return_value="debug"):
            with pytest.raises(SystemExit):
                agent.run()
    finally:
        agent_module.systemd_watchdog = original

    out = capsys.readouterr().out
    assert '"version": "test"' in out  # the indent=2 payload dump made it out


@patch("fivenines_agent.agent.systemd_inventory_sync", return_value=True)
@patch("fivenines_agent.agent.dry_run", return_value=False)
@patch("fivenines_agent.agent.collect_metrics")
@patch("fivenines_agent.agent.packages_sync")
def test_run_survives_unserializable_payload(mock_ps, mock_cm, mock_dr, mock_sis):
    """A collector that leaks a non-JSON-serializable value must cost one
    dropped tick, not the whole agent (serialization moved onto the main loop
    with compress-at-enqueue)."""
    agent = make_agent()
    agent.config = {"enabled": True, "interval": 60}
    agent.synchronizer.get_config.return_value = agent.config
    agent._systemd_force_resend = False
    agent.permissions.get_reasons.return_value = {}

    def poison(config, data, telemetry=None, permissions=None):
        data["bad"] = object()  # not JSON-serializable

    mock_cm.side_effect = poison

    def stop_loop(_start):
        agent_module.exit_event.set()

    agent._wait_interval = stop_loop

    original = agent_module.systemd_watchdog
    try:
        agent_module.systemd_watchdog = None
        agent_module.exit_event.clear()
        with pytest.raises(SystemExit) as exc_info:
            agent.run()
        assert exc_info.value.code == 0  # clean shutdown, not a crash
    finally:
        agent_module.systemd_watchdog = original

    payload_calls = [c for c in agent.queue.put.call_args_list if c.args[0] is not None]
    assert payload_calls == []  # tick dropped, nothing enqueued


@pytest.mark.parametrize("payload_too", [True, False])
@patch("fivenines_agent.agent.systemd_inventory_sync", return_value=True)
@patch("fivenines_agent.agent.dry_run", return_value=False)
@patch("fivenines_agent.agent.collect_metrics")
@patch("fivenines_agent.agent.packages_sync")
def test_a_payload_the_debug_log_cannot_show_costs_that_line_alone(
    mock_ps, mock_cm, mock_dr, mock_sis, capsys, monkeypatch, payload_too
):
    agent = make_agent()
    agent.synchronizer.get_config.return_value = agent.config

    if payload_too:

        def collect(config, data, telemetry=None, permissions=None):
            data["bad"] = object()  # not JSON-serializable

        mock_cm.side_effect = collect
    else:
        dumps = MagicMock(side_effect=RecursionError("too deep"))
        monkeypatch.setattr(agent_module, "json", MagicMock(dumps=dumps))
    agent._wait_interval = lambda _start: agent_module.exit_event.set()
    agent_module.exit_event.clear()
    with patch.object(agent_module, "systemd_watchdog", None), patch(
        "fivenines_agent.debug.log_level", return_value="debug"
    ):
        with pytest.raises(SystemExit) as exc_info:
            agent.run()
    assert exc_info.value.code == 0
    assert "Payload not shown: " in capsys.readouterr().out
    puts = [c.args[0] for c in agent.queue.put.call_args_list]
    queued = [p for p in puts if isinstance(p, QueuedPayload)]
    assert len(queued) == (0 if payload_too else 1)


@patch("fivenines_agent.agent.systemd_inventory_sync", return_value=True)
@patch("fivenines_agent.agent.dry_run", return_value=True)
@patch("fivenines_agent.agent.collect_metrics")
@patch("fivenines_agent.agent.packages_sync")
def test_a_dry_run_that_cannot_show_its_payload_fails(
    mock_ps, mock_cm, mock_dr, mock_sis, capsys
):
    # It is there to print it, and ci/test-distro.sh reads its exit code.
    def collect(config, data, telemetry=None, permissions=None):
        data["bad"] = object()  # not JSON-serializable

    mock_cm.side_effect = collect
    agent = make_agent()
    agent.synchronizer.get_config.return_value = agent.config
    agent_module.exit_event.clear()
    with patch.object(agent_module, "systemd_watchdog", None), patch(
        "fivenines_agent.debug.log_level", return_value="debug"
    ):
        with pytest.raises(SystemExit) as exc_info:
            agent.run()
    assert exc_info.value.code == 1
    assert "Payload not shown" not in capsys.readouterr().out


@patch("fivenines_agent.agent.systemd_inventory_sync", return_value=True)
@patch("fivenines_agent.agent.dry_run", return_value=False)
@patch("fivenines_agent.agent.collect_metrics")
@patch("fivenines_agent.agent.packages_sync")
def test_run_queues_a_non_finite_value_as_null(mock_ps, mock_cm, mock_dr, mock_sis):
    """#447: an inf or nan a collector returns goes as null, the rest of the
    tick as read. json.dumps wrote them as Infinity/NaN, which the server's
    strict parser refuses, so the whole tick was lost."""
    # Value: protects=one non-finite reading costs that value, not every collector's tick; fails_when=the loop serializes with json.dumps' default allow_nan, or drops the tick; why_new=the encoder's own tests do not go through Agent.run's queue; seam=collect_metrics; no_claim=the synchronizer's send
    agent = make_agent()
    agent.config = {"enabled": True, "interval": 60}
    agent.synchronizer.get_config.return_value = agent.config
    agent._systemd_force_resend = False
    agent.permissions.get_reasons.return_value = {}

    def collect(config, data, telemetry=None, permissions=None):
        data["caddy"] = {"upstreams": [{"fails": float("inf"), "num_requests": 3}]}
        data["cpu"] = {"percent": 12.5}

    mock_cm.side_effect = collect

    def stop_loop(_start):
        agent_module.exit_event.set()

    agent._wait_interval = stop_loop

    original = agent_module.systemd_watchdog
    try:
        agent_module.systemd_watchdog = None
        agent_module.exit_event.clear()
        with pytest.raises(SystemExit) as exc_info:
            agent.run()
        assert exc_info.value.code == 0
    finally:
        agent_module.systemd_watchdog = original

    (queued,) = [
        c.args[0]
        for c in agent.queue.put.call_args_list
        if isinstance(c.args[0], QueuedPayload)
    ]

    def refuse(token):
        raise AssertionError(f"not JSON: {token}")

    sent = json.loads(gzip.decompress(queued.body), parse_constant=refuse)
    assert sent["caddy"] == {"upstreams": [{"fails": None, "num_requests": 3}]}
    assert sent["cpu"] == {"percent": 12.5}


# --- the exit code after an unexpected error (#272) ---


def _run_until_exit(agent):
    """Run the loop with no watchdog; return the SystemExit code and every
    log() call."""
    original = agent_module.systemd_watchdog
    try:
        agent_module.systemd_watchdog = None
        agent_module.exit_event.clear()
        with patch.object(agent_module, "log") as mock_log:
            with pytest.raises(SystemExit) as exc_info:
                agent.run()
    finally:
        agent_module.systemd_watchdog = original
    return exc_info.value.code, mock_log.call_args_list


# Value: protects=an agent ended by an unexpected error exits non-zero, which
# is what makes WinSW leave the restart to the SCM's failure actions; with
# exit code 0 WinSW reports the service stopped and a Windows host stayed
# silent until someone started it; fails_when=Agent.run exits 0 after an
# exception, skips _cleanup, or logs the raw message (unredacted, and with a
# character the stdout may not encode); why_new=every run() test ended the
# loop through exit_event; seam=collect_metrics raises; no_claim=that WinSW
# and the SCM restart the service (the Windows E2E kills the agent for that).
@patch("fivenines_agent.agent.dry_run", return_value=False)
@patch("fivenines_agent.agent.collect_metrics")
def test_run_exits_non_zero_after_an_unexpected_error(mock_cm, mock_dr):
    agent = make_agent()
    agent.synchronizer.get_config.return_value = agent.config
    mock_cm.side_effect = RuntimeError("boom \u63a5 password=hunter2hunter2\nforged")

    code, logged = _run_until_exit(agent)

    assert code == 1
    errors = [c.args[0] for c in logged if c.args[1:] == ("error",)]
    assert errors[0] == "Error: RuntimeError: boom \\u63a5 password=[REDACTED] forged"
    # Then the stack frames, line by line through log_safe: they name where
    # the loop died. The message is not repeated there: split at its newline
    # it would ship "forged" as a line of its own, and a secret split across
    # two lines would escape the redaction.
    assert errors[1] == "Traceback (most recent call last):"
    assert any("in run" in line for line in errors[2:])
    assert any("mock" in line for line in errors[2:])
    assert "forged" not in errors[1:]
    assert not any("hunter2" in line for line in errors)
    # _cleanup still ran: the synchronizer was stopped and woken.
    agent.synchronizer.stop.assert_called_once_with()
    agent.queue.put.assert_called_with(None)


@patch("fivenines_agent.agent.dry_run", return_value=False)
@patch("fivenines_agent.agent.collect_metrics")
def test_the_error_path_arms_the_exit_deadline_before_its_first_line(mock_cm, mock_dr):
    """A stdout nobody reads must not hold the process in the Error line,
    before _cleanup ran (#284): the deadline comes first, with code 1."""
    agent = make_agent()
    agent.synchronizer.get_config.return_value = agent.config
    mock_cm.side_effect = RuntimeError("boom")
    order = []
    arm = agent_module.shutdown.arm_exit_deadline
    arm.reset_mock()
    arm.side_effect = lambda code: order.append(("arm", code))
    original_log = agent_module.log
    try:
        agent_module.systemd_watchdog, saved = None, agent_module.systemd_watchdog
        agent_module.exit_event.clear()
        with patch.object(
            agent_module, "log", side_effect=lambda *a: order.append(a[0])
        ), pytest.raises(SystemExit):
            agent.run()
    finally:
        agent_module.systemd_watchdog = saved
        arm.side_effect = None
    assert agent_module.log is original_log
    first_error = order.index("Error: RuntimeError: boom")
    assert ("arm", 1) in order[:first_error]


def test_a_dry_run_arms_no_exit_deadline():
    """A dry run starts no worker: a deadline there would only cut the end of
    its output when the reader (a pager) pauses."""
    agent = Agent.__new__(Agent)
    agent.queue = MagicMock()
    agent.synchronizer = None
    agent.log_uploader = None
    agent.image_inventory_uploader = None
    agent.apt_state_worker = None
    arm = agent_module.shutdown.arm_exit_deadline
    arm.reset_mock()
    with patch.object(agent_module, "dry_run", return_value=True), patch(
        "fivenines_agent.agent.shutdown_mqtt"
    ), pytest.raises(SystemExit):
        agent._cleanup(0)
    arm.assert_not_called()


@patch("fivenines_agent.agent.dry_run", return_value=False)
@patch("fivenines_agent.agent.collect_metrics")
def test_run_exits_non_zero_when_a_base_exception_ends_the_loop(mock_cm, mock_dr):
    """Not an Exception, still a crash: logged with its traceback (_cleanup's
    SystemExit replaces it, and Python prints nothing for a SystemExit), and
    the exit code is non-zero, never 0."""

    class _NotAnException(BaseException):
        pass

    agent = make_agent()
    agent.synchronizer.get_config.return_value = agent.config
    mock_cm.side_effect = _NotAnException("leaked")

    code, logged = _run_until_exit(agent)

    assert code == 1
    errors = [c.args[0] for c in logged if c.args[1:] == ("error",)]
    assert errors[0] == "Error: _NotAnException: leaked"
    assert errors[1] == "Traceback (most recent call last):"


# Value: protects=a crash still reaches _cleanup's stop of the worker threads
# and the non-zero exit when stdout itself fails (adversarial review,
# reproduced: with stdout on /dev/full the Error line raised, _cleanup's first
# line raised again, the non-daemon synchronizer was never stopped and the
# process hung with no exit code); fails_when=log() lets an OSError out;
# why_new=the other run() tests replace log() itself; seam=none;
# no_claim=a real full disk (a stub stdout raises OSError on every write).
@patch("fivenines_agent.agent.dry_run", return_value=False)
@patch("fivenines_agent.agent.collect_metrics")
def test_run_exits_non_zero_when_stdout_fails_during_the_crash(
    mock_cm, mock_dr, monkeypatch
):
    class _FullDisk:
        errors = "strict"

        def write(self, text):
            raise OSError(28, "No space left on device")

        def flush(self):
            pass

    agent = make_agent()
    agent.synchronizer.get_config.return_value = agent.config
    mock_cm.side_effect = RuntimeError("boom")
    monkeypatch.delenv("LOG_LEVEL", raising=False)
    monkeypatch.setattr(sys, "stdout", _FullDisk())

    original = agent_module.systemd_watchdog
    try:
        agent_module.systemd_watchdog = None
        agent_module.exit_event.clear()
        with pytest.raises(SystemExit) as exc_info:
            agent.run()
    finally:
        agent_module.systemd_watchdog = original

    assert exc_info.value.code == 1
    agent.synchronizer.stop.assert_called_once_with()
    # Joined under the shared shutdown bound (#284), never without one.
    (timeout,) = agent.synchronizer.join.call_args.args
    # (1e-6: (now + timeout) - now is rounded.)
    assert 0 < timeout <= agent_module.shutdown.JOIN_TIMEOUT + 1e-6
    agent.queue.put.assert_called_with(None)


# --- the wait between ticks feeds the watchdog (#392) ---


class _FakeExitEvent:
    """exit_event under a fake clock: wait() moves the clock by its timeout,
    and sets itself once `stop_after` seconds have passed."""

    def __init__(self, clock, stop_after=None):
        self.clock = clock
        self.stop_after = stop_after
        self.waits = []

    def wait(self, timeout):
        self.waits.append(timeout)
        # A real wait ends a little after its time, never on it to the last bit.
        self.clock[0] += timeout + 1e-9
        return self.stop_after is not None and self.clock[0] >= self.stop_after


def _wait_under_fake_clock(
    agent, running_time, stop_after=None, logging=0.0, feeding=0.0
):
    clock = [float(running_time)]
    event = _FakeExitEvent(clock, stop_after)

    def feed():
        event.waits.append("feed")
        clock[0] += feeding

    if agent._watchdog is not None:
        agent._watchdog.notify.side_effect = feed
    with patch.object(agent_module, "exit_event", event), patch.object(
        agent_module.time, "monotonic", lambda: clock[0]
    ), patch.object(
        agent_module, "log", lambda *_: clock.append(clock.pop() + logging)
    ):
        agent._wait_interval(0.0)
    return event.waits, clock[0] - running_time


# Value: protects=#392: an interval of 90s or more is slept in slices of
# WATCHDOG_FEED_PERIOD with the watchdog fed between them, so systemd
# (WatchdogSec=90) never kills the agent during its sleep; fails_when=the
# rest of the interval is one exit_event.wait (300s with no feed: SIGABRT,
# then a Restart=always loop); why_new=the existing wait tests check the
# length of one wait only; seam=exit_event and time.monotonic under a fake
# clock; no_claim=a real systemd (the unit's WatchdogSec is not read).
def test_a_long_interval_is_slept_in_watchdog_fed_slices():
    agent = make_agent()
    agent.config = {"enabled": True, "interval": 300}
    agent._watchdog = MagicMock()
    events, slept = _wait_under_fake_clock(agent, 0.5)
    assert slept == pytest.approx(299.5)
    waits = events[1::2]
    assert all(w <= agent_module.WATCHDOG_FEED_PERIOD for w in waits)
    assert agent_module.WATCHDOG_FEED_PERIOD * 3 <= 90
    # A feed before each slice, the first included: the tick's last send
    # can run past its ladder's budget before the wait starts.
    assert events[0::2] == ["feed"] * len(waits) == ["feed"] * 10


def test_a_short_interval_is_one_wait_after_a_feed():
    agent = make_agent()
    agent.config = {"enabled": True, "interval": 5}
    agent._watchdog = MagicMock()
    events, _ = _wait_under_fake_clock(agent, 10.0)
    assert events == ["feed", pytest.approx(0.1)]


@pytest.mark.parametrize("interval", [7, 100])
def test_the_time_a_feed_takes_counts_in_the_interval(interval):
    agent = make_agent()
    agent.config = {"enabled": True, "interval": interval}
    agent._watchdog = MagicMock()
    events, slept = _wait_under_fake_clock(agent, 1.0, feeding=0.025)
    assert slept == pytest.approx(interval - 1.0)
    assert events[0::2] == ["feed"] * len(events[1::2])


def test_a_feed_longer_than_what_is_left_is_followed_by_no_wait():
    agent = make_agent()
    agent.config = {"enabled": True, "interval": 5}
    agent._watchdog = MagicMock()
    events, slept = _wait_under_fake_clock(agent, 10.0, feeding=0.2)
    assert events == ["feed"]
    assert slept == pytest.approx(0.2)


def test_what_the_wait_itself_logs_counts_in_the_interval():
    agent = make_agent()
    agent.config = {"enabled": True, "interval": 20}
    events, slept = _wait_under_fake_clock(agent, 1.0, logging=0.005)
    assert slept == pytest.approx(19.0)
    assert events == [pytest.approx(19.0 - 2 * 0.005)]


def test_a_shutdown_ends_the_sliced_wait():
    agent = make_agent()
    agent.config = {"enabled": True, "interval": 3600}
    agent._watchdog = MagicMock()
    events, slept = _wait_under_fake_clock(agent, 0, stop_after=45)
    # No feed after the wait the shutdown ended.
    assert events == ["feed", 30, "feed", 30]


def test_the_sliced_wait_works_without_a_watchdog():
    agent = make_agent()
    agent.config = {"enabled": True, "interval": 100}
    waits, slept = _wait_under_fake_clock(agent, 0)
    assert waits == pytest.approx([30, 30, 30, 10])
    assert slept == pytest.approx(100)


# Value: protects=the watchdog is fed after the config fetch and between the
# two synchronous sends of a tick (/packages, then /systemd_inventory), each
# a retry ladder of up to SEND_LADDER_BUDGET during an outage; fails_when=one
# feed covers a fetch and the collection, or both ladders (2 * 45s past
# WatchdogSec=90); why_new=the feed count was only checked as "called";
# seam=get_config and the two sync wrappers; no_claim=a real outage.
@patch("fivenines_agent.agent.dry_run", return_value=True)
@patch("fivenines_agent.agent.collect_metrics")
def test_each_synchronous_send_phase_is_fed(mock_cm, mock_dr):
    agent = make_agent()
    config = agent.config
    wd = MagicMock()
    order = []

    def get_config():
        order.append("fetch")
        return config

    agent.synchronizer.get_config.side_effect = get_config
    wd.notify.side_effect = lambda: order.append("feed")
    agent._packages_sync_with_telemetry = lambda: order.append("packages")
    agent._systemd_inventory_sync_with_telemetry = lambda: order.append("inventory")
    mock_wd_module = MagicMock()
    mock_wd_module.watchdog.return_value = wd
    original = agent_module.systemd_watchdog
    try:
        agent_module.systemd_watchdog = mock_wd_module
        agent_module.exit_event.clear()
        with pytest.raises(SystemExit):
            agent.run()
    finally:
        agent_module.systemd_watchdog = original
    assert order == [
        "feed",
        "fetch",
        "feed",
        "feed",
        "packages",
        "feed",
        "inventory",
        "feed",  # before the wait for an enrollment, at the end
    ]
    # The sliced wait feeds the same watchdog run() made ready.
    assert agent._watchdog is wd


# --- _cleanup's exit is bounded (#284, #287) ---


# Value: protects=_cleanup arms the hard exit with the loop's exit code before
# anything that can block, stops every worker before waiting for any (a stuck
# one cannot delay another's stop), waits under one shared bound and names
# the workers it abandons; fails_when=the deadline is armed late or with
# another code, a worker is joined before the next is stopped, or the joins
# get a timeout each; why_new=the per-thread tests check one worker each;
# seam=the workers are mocks, shutdown.join_all reports one still alive;
# no_claim=that the abandoned thread ends (tests/test_shutdown.py runs it).
def test_cleanup_stops_every_worker_then_waits_once_and_names_the_abandoned():
    events = MagicMock()
    agent = Agent.__new__(Agent)
    agent.queue = events.queue
    agent.synchronizer = events.synchronizer
    agent.log_uploader = events.log_uploader
    agent.log_queue = events.log_queue
    agent.image_inventory_uploader = events.image_inventory_uploader
    agent.image_inventory_uploader.name = "ImageInventoryUploader"
    agent.image_inventory_queue = events.image_inventory_queue
    agent.apt_state_worker = events.apt_state_worker
    agent.log_lines = events.log_lines
    events.join_all.return_value = [agent.image_inventory_uploader]
    with patch.object(
        agent_module.shutdown, "arm_exit_deadline", events.arm_exit_deadline
    ), patch.object(agent_module.shutdown, "join_all", events.join_all), patch.object(
        agent_module.shutdown, "exit_now", events.exit_now
    ), patch(
        "fivenines_agent.agent.shutdown_mqtt", events.shutdown_mqtt
    ), patch(
        "fivenines_agent.agent.log", events.log
    ), pytest.raises(
        SystemExit
    ) as exc_info:
        agent._cleanup(1)

    assert exc_info.value.code == 1
    names = [c[0] for c in events.mock_calls]
    # Before the first line, which a stdout nobody reads can hold. The backlog
    # goes before the sender is told: it would take the oldest.
    assert names[:5] == [
        "queue.keep_newest",
        "synchronizer.stop",
        "queue.put",
        "arm_exit_deadline",
        "log",
    ]
    events.arm_exit_deadline.assert_called_once_with(1)
    assert names.index("join_all") > max(
        names.index(n)
        for n in (
            "synchronizer.stop",
            "log_uploader.stop",
            "image_inventory_uploader.stop",
            "apt_state_worker.stop",
            "log_lines.stop",
        )
    )
    events.join_all.assert_called_once_with(
        [
            agent.synchronizer,
            agent.log_uploader,
            agent.image_inventory_uploader,
            agent.apt_state_worker,
            agent.log_lines,
        ]
    )
    events.log.assert_called_with(
        "Still running at shutdown, abandoned: ImageInventoryUploader", "info"
    )
    assert names.index("shutdown_mqtt") > names.index("join_all")
    # The process ends at once with the code, after MQTT's teardown, not
    # through the interpreter's exit beside the abandoned worker.
    events.exit_now.assert_called_once_with(1)
    assert names.index("exit_now") > names.index("shutdown_mqtt")


def test_no_memory_to_trim_the_queue_still_arms_the_exit():
    agent = Agent.__new__(Agent)
    agent.queue = MagicMock()
    agent.queue.keep_newest.side_effect = MemoryError
    agent.synchronizer = MagicMock()
    arm = agent_module.shutdown.arm_exit_deadline
    arm.reset_mock()
    with patch.object(agent_module, "dry_run", return_value=False):
        with pytest.raises(MemoryError):
            agent._begin_shutdown(1)
        arm.assert_called_once_with(1)
        # Not told yet: the next call does it.
        agent.queue.keep_newest.side_effect = None
        agent._begin_shutdown(1)
        agent._begin_shutdown(1)
    agent.queue.put.assert_called_once_with(None)


def test_cleanup_with_every_worker_finished_still_ends_through_exit_now():
    """Nothing abandoned, and still never the interpreter's exit: daemon
    threads other than the workers (a call_bounded worker on a stuck command,
    a driver's monitor) may still run, and atexit joins may never return."""
    agent = Agent.__new__(Agent)
    agent.queue = MagicMock()
    agent.synchronizer = None
    agent.log_uploader = None
    agent.image_inventory_uploader = None
    with patch.object(agent_module.shutdown, "join_all", return_value=[]), patch(
        "fivenines_agent.agent.shutdown_mqtt"
    ), pytest.raises(SystemExit) as exc_info:
        agent._cleanup(0)
    assert exc_info.value.code == 0
    agent_module.shutdown.exit_now.assert_called_once_with(0)
