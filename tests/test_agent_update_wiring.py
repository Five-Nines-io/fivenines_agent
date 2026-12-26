"""How the agent loop drives auto-update step 1: the request follows the
server's config in both branches, `progress` is written only after a tick
whose payload was queued, and the payload carries the updater's block."""

import os
import sys
import threading
import types
import uuid
from unittest.mock import MagicMock, patch

import pytest

sys.modules.setdefault("libvirt", MagicMock())

import fivenines_agent.agent as agent_module  # noqa: E402  # diff-guard-ok: libvirt is stubbed before the agent import
from fivenines_agent import (  # noqa: E402  # diff-guard-ok: libvirt is stubbed before the agent import
    agent_update,
)
from fivenines_agent.log_capture import (  # noqa: E402  # diff-guard-ok: libvirt is stubbed before the agent import
    CaptureCoordinator,
)
from fivenines_agent.synchronization_queue import (  # noqa: E402  # diff-guard-ok: libvirt is stubbed before the agent import
    SynchronizationQueue,
)
from fivenines_agent.synchronizer import (  # noqa: E402  # diff-guard-ok: libvirt is stubbed before the agent import
    Synchronizer,
)

Agent = agent_module.Agent


def make_agent(config):
    agent = Agent.__new__(Agent)
    agent.config = config
    agent.synchronizer = MagicMock()
    agent.synchronizer.get_config.return_value = config
    agent.log_uploader = None
    agent.image_inventory_uploader = None
    agent.permissions = MagicMock()
    agent.permissions.get_all.return_value = {}
    agent.permissions.get_reasons.return_value = {}
    agent.permissions.refresh_due.return_value = False
    agent._last_recheck_token = agent_module._RECHECK_UNSET
    agent._systemd_force_resend = False
    agent.queue = MagicMock()
    agent.static_data = {"version": "test"}
    agent._telemetry = {}
    agent.update_request = MagicMock()
    agent.synchronizer.with_config.side_effect = lambda look: look(config)
    agent.health_records = MagicMock()
    return agent


def run_one_tick(agent):
    """The code the agent ends with."""
    agent._wait_interval = lambda _t: agent_module.exit_event.set()

    def wait(timeout=None):
        agent_module.exit_event.set()
        return True

    original = agent_module.systemd_watchdog
    try:
        agent_module.systemd_watchdog = None
        agent_module.exit_event.clear()
        with patch.object(agent_module.exit_event, "wait", wait):
            with pytest.raises(SystemExit) as ended:
                agent.run()
    finally:
        agent_module.systemd_watchdog = original
        agent_module.exit_event.clear()
    return ended.value.code


@patch("fivenines_agent.agent.updater_status", return_value={"updater": "systemd"})
@patch("fivenines_agent.agent.systemd_inventory_sync", return_value=True)
@patch("fivenines_agent.agent.dry_run", return_value=False)
@patch("fivenines_agent.agent.collect_metrics")
@patch("fivenines_agent.agent.packages_sync")
def test_an_enabled_tick_relays_the_request_and_records_progress(*_mocks):
    config = {"enabled": True, "interval": 60, "agent_update": {"version": "9.9.9"}}
    agent = make_agent(config)
    order = []
    agent.queue.put.side_effect = lambda item: order.append("queued")
    agent.health_records.tick_completed.side_effect = lambda interval: order.append(
        ("progress", interval)
    )
    run_one_tick(agent)
    agent.update_request.apply.assert_called_once_with(config)
    assert order[:2] == ["queued", ("progress", 60)]
    # The status file is the one for the directory the agent's state files
    # use (read before .env), not whatever config_dir() says later.
    agent_module.updater_status.assert_called_with(
        directory=agent_module.CONFIG_DIR, install=None
    )
    agent.health_records.tick_idle.assert_not_called()


@patch("fivenines_agent.agent.dry_run", return_value=False)
def test_a_disabled_host_relays_the_request_without_progress(_dr):
    config = {"enabled": False, "agent_update": {"version": "9.9.9"}}
    agent = make_agent(config)
    run_one_tick(agent)
    agent.update_request.apply.assert_called_once_with(config)
    agent.health_records.tick_completed.assert_not_called()
    agent.health_records.tick_idle.assert_called_once_with(60)


@patch("fivenines_agent.agent.dry_run", return_value=False)
def test_no_idle_tick_before_the_first_config(_dr):
    config = {"enabled": None}
    agent = make_agent(config)
    run_one_tick(agent)
    agent.health_records.tick_idle.assert_not_called()


@patch("fivenines_agent.agent.dry_run", return_value=False)
def test_a_disabled_host_without_health_records(_dr):
    agent = make_agent({"enabled": False})
    agent.health_records = None
    run_one_tick(agent)


@patch("fivenines_agent.agent.systemd_inventory_sync", return_value=True)
@patch("fivenines_agent.agent.dry_run", return_value=False)
@patch("fivenines_agent.agent.collect_metrics")
@patch("fivenines_agent.agent.packages_sync")
def test_a_dropped_tick_records_no_progress(_ps, mock_cm, _dr, _sis):
    mock_cm.side_effect = lambda config, data, *a, **kw: data.update(bad=object())
    agent = make_agent({"enabled": True, "interval": 60})
    run_one_tick(agent)
    agent.health_records.tick_completed.assert_not_called()


@patch("fivenines_agent.agent.systemd_inventory_sync", return_value=True)
@patch("fivenines_agent.agent.dry_run", return_value=False)
@patch("fivenines_agent.agent.collect_metrics")
@patch("fivenines_agent.agent.packages_sync")
def test_an_agent_built_without_them_still_ticks(*_mocks):
    agent = make_agent({"enabled": True, "interval": 60})
    del agent.update_request
    del agent.health_records
    run_one_tick(agent)
    payload_calls = [c for c in agent.queue.put.call_args_list if c.args[0] is not None]
    assert len(payload_calls) == 1


@patch("fivenines_agent.agent.collect_metrics")
def test_the_payload_carries_the_updater_block(_cm):
    agent = make_agent({"enabled": True})
    data = {}
    with patch("fivenines_agent.agent.updater_status", return_value=None):
        agent._collect_metrics(data)
    assert "agent_update" in data and data["agent_update"] is None
    with patch(
        "fivenines_agent.agent.updater_status", return_value={"updater": "openrc"}
    ):
        agent._collect_metrics(data)
    assert data["agent_update"] == {"updater": "openrc"}


def _construct(tmp_path, dry):
    (tmp_path / "TOKEN").write_text("token\n")
    perms = MagicMock()
    perms.get_all.return_value = {}
    perms.get_reasons.return_value = {}
    with patch("fivenines_agent.agent.setup_signals"), patch(
        "fivenines_agent.agent.get_permissions", return_value=perms
    ), patch("fivenines_agent.agent.print_capabilities_banner"), patch(
        "fivenines_agent.agent.CONFIG_DIR", str(tmp_path)
    ), patch(
        "fivenines_agent.agent.dry_run", return_value=dry
    ), patch(
        "fivenines_agent.agent.Synchronizer"
    ) as sync_class, patch(
        "fivenines_agent.agent.get_user_context", return_value={}
    ), patch(
        "fivenines_agent.agent.get_machine_id", return_value="machine"
    ), patch(
        "fivenines_agent.agent.PackageStateWorker"
    ), patch(
        "fivenines_agent.agent.LogUploader"
    ), patch(
        "fivenines_agent.agent.ImageInventoryUploader"
    ):
        return Agent(), sync_class


def test_init_hands_the_health_records_to_the_synchronizer(tmp_path):
    agent, sync_class = _construct(tmp_path, dry=False)
    assert agent.health_records.progress_path == str(tmp_path / "progress")
    assert agent.update_request.path == str(tmp_path / "update_request")
    assert sync_class.call_args.kwargs == {
        "health": agent.health_records,
        "link": agent.uptime_checks.link,
        "stopping": agent_module.exit_event.is_set,
        "before_install": agent.update_request.withdraw,
    }


def test_init_writes_no_health_record_in_dry_run(tmp_path):
    agent, sync_class = _construct(tmp_path, dry=True)
    assert agent.health_records is None
    sync_class.assert_not_called()


# Generated by gstack /ship coverage audit
# Value: protects=a --dry-run tick never touches update_request (module
# docstring: nothing here is written under --dry-run); fails_when=the
# update_request.apply call moves out of the synchronizer branch, so the
# dry run's _DRY_RUN_CONFIG (enabled, no agent_update key) removes the
# request the running service relayed to the updater; why_new=every wiring
# test runs with a synchronizer, and _construct only checks __init__;
# seam=none; no_claim=what the service itself writes.
def test_a_dry_run_tick_leaves_the_services_request_alone(tmp_path):
    from fivenines_agent.agent_update import UpdateRequest

    request_file = tmp_path / "update_request"
    request_file.write_text("version=9.9.9\nretry=\n")
    agent = make_agent(None)
    agent.synchronizer = None
    agent.health_records = None
    agent.update_request = UpdateRequest("1.0.0", str(tmp_path))
    with patch("fivenines_agent.agent.dry_run", return_value=True), patch(
        "fivenines_agent.agent.dry_run_payload", return_value=None
    ), patch("fivenines_agent.agent.systemd_inventory_sync", return_value=True), patch(
        "fivenines_agent.agent.collect_metrics"
    ), patch(
        "fivenines_agent.agent.packages_sync"
    ):
        run_one_tick(agent)
    assert agent.config is agent_module._DRY_RUN_CONFIG
    assert request_file.read_text() == "version=9.9.9\nretry=\n"


@patch("fivenines_agent.agent.dry_run", return_value=False)
@pytest.mark.parametrize("enabled", [False, None])
def test_each_pass_gives_the_user_updater_a_look(_dr, enabled):
    agent = make_agent({"enabled": enabled})
    agent.update_request.apply.return_value = True
    agent.update_request.asked = False
    agent.user_updater = MagicMock()
    run_one_tick(agent)
    agent.user_updater.poll.assert_called_once_with(
        True, asked=False, leftover=agent.update_request.leftover
    )


def test_init_starts_no_user_updater_outside_a_user_installation(tmp_path):
    agent, _sync = _construct(tmp_path, dry=False)
    assert agent.user_install is None and agent.user_updater is None


def test_init_builds_the_user_updater_of_a_user_installation(tmp_path):
    with patch("fivenines_agent.agent.user_install_dir", return_value="/home/u/inst"):
        agent, _sync = _construct(tmp_path, dry=False)
    assert agent.user_install == "/home/u/inst"
    assert agent.user_updater.install == "/home/u/inst"
    assert agent.user_updater.request_path == agent.update_request.path


def test_init_starts_no_user_updater_in_dry_run(tmp_path):
    with patch("fivenines_agent.agent.user_install_dir", return_value="/home/u/inst"):
        agent, _sync = _construct(tmp_path, dry=True)
    assert agent.user_install == "/home/u/inst"
    assert agent.user_updater is None


# Value: protects=the agent begins no round, and no update after the fetch,
# once a stop is asked of it; fails_when=the loop goes on after the fetch or the
# refresh; why_new=found by a review (#443); seam=the stop comes out of each of
# the two calls, the update between them;
# no_claim=a stop that comes later in the pass (the test after this one).
@pytest.mark.parametrize("enabled", [None, False, True])
@pytest.mark.parametrize("during", ["get_config", "refresh"])
@patch("fivenines_agent.agent.dry_run", return_value=False)
def test_a_stop_during_the_fetch_or_the_refresh_begins_nothing(_dr, during, enabled):
    agent = make_agent({"enabled": enabled, "agent_update": {"version": "9.9.9"}})
    agent.user_updater = MagicMock()
    agent._collect_metrics = MagicMock()
    refresh = agent._apply_config_driven_refresh = MagicMock()

    def stop(*_args):
        agent_module.exit_event.set()
        return agent.config

    called = agent.synchronizer.get_config if during == "get_config" else refresh
    called.side_effect = stop
    run_one_tick(agent)
    assert refresh.called is (during == "refresh")
    assert agent.update_request.apply.called is (during == "refresh")
    assert agent.user_updater.poll.called is (during == "refresh")
    agent._collect_metrics.assert_not_called()
    queued = [c.args[0] for c in agent.queue.put.call_args_list]
    assert [item for item in queued if item is not None] == []
    agent_module.shutdown.arm_exit_deadline.assert_called_with(0)


def test_the_watchdog_is_fed_before_the_wait_for_an_enrollment():
    """The wait for the first config before it can have taken 45 seconds."""
    calls = MagicMock()
    agent = make_agent({"enabled": True})
    agent.synchronizer, agent._watchdog = calls.sync, calls.watchdog
    agent._finish_before_a_stop()
    names = [name for name, _args, _kwargs in calls.mock_calls]
    assert names[0] == "watchdog.notify" and names[-1] == "sync.finish_enrollment"


# Value: protects=an answer under way at the stop is still taken in when an
# update request is on disk; fails_when=the loop ends without it, or asks again; why_new=found by a review (#443);
# seam=the real sender and the real loop, only the one attempt is the test's;
# no_claim=an answer that needs more than the 44 seconds a stop has.
@pytest.mark.parametrize("on_disk", [b"version=9.9.9\nretry=\n", b"\xff", None])
@pytest.mark.parametrize("answers", [True, False])
@patch("fivenines_agent.agent.dry_run", return_value=False)
def test_a_stop_during_the_first_fetch_still_takes_back_a_request(
    _dr, answers, on_disk, tmp_path, monkeypatch
):
    held = tmp_path / agent_update.REQUEST_FILE
    if on_disk is not None:
        held.write_bytes(on_disk)
    stopping = agent_module.exit_event.is_set
    agent = make_agent(None)
    agent.update_request = agent_update.UpdateRequest(
        "1.0.0", str(tmp_path), stopping=stopping
    )
    agent.user_updater = None
    sync = agent.synchronizer = Synchronizer(
        str(uuid.UUID(int=1)),
        SynchronizationQueue(),
        {},
        stopping=stopping,
        before_install=agent.update_request.apply,
    )
    sync.config["request_options"] = {"timeout": 5, "retry": 3, "retry_interval": 9}
    agent.queue = sync.queue
    tried, trying, end = [], threading.Event(), threading.Event()

    def attempt():
        tried.append(1)
        trying.set()
        assert end.wait(20)
        if not answers:
            raise OSError("down")
        answer = types.SimpleNamespace(
            status=200, read=lambda: b'{"config": {"enabled": true}}'
        )
        return MagicMock(**{"getresponse.return_value": answer})

    def first_pass():  # what run() does before it asks for the config
        sync.start()
        assert trying.wait(20)
        threading.Timer(0.3, agent_module.exit_event.set).start()
        threading.Timer(1.5, end.set).start()

    ended, left, cleanup = [], [], agent._cleanup

    def ends(code):
        ended.append(end.is_set())
        # Before the shutdown, which a limit can end.
        left.append(held.exists())
        cleanup(code)

    sync.get_conn = attempt
    agent._handle_sighup_refresh = first_pass
    agent._cleanup = ends
    assert run_one_tick(agent) == 0
    # The answer is waited for only when a request, readable or not, is there.
    assert ended == [on_disk is not None]
    assert left == [on_disk is not None and not answers]
    assert [held.exists()] == left
    assert tried == [1]
    sync.join(20)
    assert not sync.is_alive()


class _RoundBegins(BaseException):
    pass


class _Quiet:
    """What the pass calls and this test has no use for. No mock: each of its
    own calls would be one more to stop in."""

    def __getattr__(self, name):
        return lambda *_args: {}


def _pass_stopped_at(folder, monkeypatch, enabled, later, stop_at):
    """One pass of the real loop, the agent's first or a `later` one, the stop
    asked as its `stop_at`th call begins, whatever that call is, up to the
    round's first reading: what had begun before the stop, what began after it,
    and the call it came in (None when the pass makes fewer)."""
    folder.mkdir()
    monkeypatch.setenv("CONFIG_DIR", str(folder))
    monkeypatch.setattr(agent_module, "dry_run", lambda: False)
    monkeypatch.setattr(
        agent_module, "systemd_watchdog", types.SimpleNamespace(watchdog=_Quiet)
    )
    monkeypatch.setattr(agent_module, "refresh_runtime_caches", lambda: None)
    monkeypatch.setattr(agent_module, "print_capabilities_banner", lambda: None)
    before, after, stopped_in, count = [], [], [], [0]
    installed = ["9.9.8"]  # by the agent before
    held = folder / agent_update.REQUEST_FILE
    held.write_bytes(b"version=9.9.8\nretry=\n")

    class Flag(agent_module.SignalFlag):
        def wait(self, timeout):  # the end of a disabled host's pass
            if self.is_set():
                return True
            sys.setprofile(None)
            raise _RoundBegins

    flag = Flag()
    monkeypatch.setattr(agent_module, "exit_event", flag)

    class Captures:
        def full(self):
            return False

        def put(self, job):
            assert job["capture_id"] == config["capture_logs"]["capture_id"]

    def popen(argv, **_kwargs):
        return None  # as one that has ended

    def begin_round(data, start):
        sys.setprofile(None)
        raise _RoundBegins

    def cleanup(exit_code):
        sys.setprofile(None)

    monkeypatch.setattr(agent_update.subprocess, "Popen", popen)
    begins = {
        os.replace: "update request",
        popen.__code__: "updater",
        Captures.put.__code__: "capture",
        begin_round.__code__: "round",
        Agent._collect.__code__: "round",
        SynchronizationQueue.put.__code__: "config request",
    }

    def profile(frame, event, arg):
        if event not in ("call", "c_call"):
            return
        called = frame.f_code if event == "call" else arg
        if called in begins:
            (after if stopped_in else before).append(begins[called])
        count[0] += 1
        if count[0] == stop_at:
            stopped_in.append(f"{called} from line {frame.f_lineno}")
            flag.set()

    agent = make_agent(None)
    agent.permissions = _Quiet()
    agent.apt_state_worker = agent.uptime_checks = agent.node_exporters = _Quiet()

    def get_config():  # as a fetch on the loop's thread installs it
        agent.update_request.apply(config)
        installed.append(config["agent_update"]["version"])
        return config

    agent.synchronizer = types.SimpleNamespace(
        get_config=get_config,
        with_config=lambda look: look(config),
        finish_enrollment=lambda **_: None,
    )
    agent.queue = SynchronizationQueue()
    agent.log_uploader = object()
    agent.log_queue = Captures()
    agent.capture_coordinator = CaptureCoordinator(str(folder / "last_capture_id"))
    agent.health_records = _Quiet()
    now = [1000.0]
    agent.update_request = agent_update.UpdateRequest(
        "1.0.0", str(folder), stopping=flag.is_set
    )
    agent.user_updater = agent_update.UserUpdater(
        str(folder),
        agent.update_request.path,
        clock=lambda: now[0],
        stopping=flag.is_set,
    )
    agent._begin_uptime_checks = begin_round
    agent._begin_shutdown = agent._cleanup = cleanup
    config = {
        "enabled": enabled,
        "agent_update": {"version": "9.9.9"},
        "logs": {"units": ["nginx.service"]},
        "capture_logs": {"capture_id": "c1", "unit": "nginx.service"},
    }
    if later:
        agent.run()
        now[0] += agent_update.USER_UPDATER_RECHECK
        config["agent_update"] = {"version": "9.9.10"}
        config["capture_logs"] = {"capture_id": "c2", "unit": "nginx.service"}
    agent_module.refresh_permissions_event.set()
    sys.setprofile(profile)
    try:
        agent.run()
    finally:
        sys.setprofile(None)
        agent_module.refresh_permissions_event.clear()
    if stopped_in and held.exists():
        if held.read_text() != f"version={installed[-1]}\nretry=\n":
            after.append("a request the server no longer makes")
    return before, after, stopped_in


# Value: protects=nothing begins once a stop is asked, whenever it comes between
# the top of a pass and the round's first reading; fails_when=
# a call is put between a look at the stop and what the look is for; why_new=
# four reviews (#443) each found one more such call by reading; seam=the calls
# are the pass's own, counted as sys.setprofile tells of them; the permissions,
# the fetch, the workers and the updater's process are stubs; no_claim=what the
# profiler does not tell of (a lock taken by `with`, a C type's constructor),
# what the stubs would do, and the instruction right after a look.
@pytest.mark.parametrize("later", [False, True], ids=["first pass", "later pass"])
@pytest.mark.parametrize("enabled", [True, False])
def test_nothing_begins_after_a_stop_whichever_call_it_comes_in(
    tmp_path, monkeypatch, enabled, later
):
    everything = ["update request", "updater"]
    everything += ["capture", "round"] if enabled else ["config request"]
    wrong, stops = [], 0
    while True:
        folder = tmp_path / str(stops)
        before, after, where = _pass_stopped_at(
            folder, monkeypatch, enabled, later, stops + 1
        )
        if not where:
            break
        stops += 1
        if after:
            wrong.append((after, where))
    assert wrong == []
    # The pass no stop came in began all of it: each look was put to the test.
    assert before == everything
    assert stops > 100


def test_a_stop_during_the_update_begins_no_capture(monkeypatch):
    """Not even its evaluation, whose lock the uploader can hold while it writes
    to a slow disk."""
    agent = make_agent({"enabled": True})
    agent.update_request = MagicMock()
    agent.user_updater = MagicMock()
    stopped = []

    def poll(_new, **_asked):
        agent_module.exit_event.set()
        stopped.append(True)

    agent.user_updater.poll.side_effect = poll
    agent._handle_capture_request = MagicMock()
    # 0: the stop ended the loop, not an error on the way.
    assert run_one_tick(agent) == 0
    assert stopped == [True]
    agent._handle_capture_request.assert_not_called()


def test_the_updater_is_told_of_a_stop(monkeypatch):
    """Whatever the pass: the agent's own flag is what it asks, and what the
    request to a system installation's updater asks."""
    made, request = MagicMock(), MagicMock()
    monkeypatch.setattr(agent_module, "UserUpdater", made)
    monkeypatch.setattr(agent_module, "UpdateRequest", request)
    monkeypatch.setattr(agent_module, "user_install_dir", lambda: "/home/a/fivenines")
    monkeypatch.setattr(agent_module, "dry_run", lambda: False)
    for name in ("setup_signals", "Synchronizer", "LogUploader"):
        monkeypatch.setattr(agent_module, name, MagicMock())
    for name in ("ImageInventoryUploader", "PackageStateWorker", "WindowsUpdateWorker"):
        monkeypatch.setattr(agent_module, name, MagicMock())
    monkeypatch.setattr(agent_module, "print_capabilities_banner", MagicMock())
    monkeypatch.setattr(agent_module, "get_machine_id", lambda: "m")
    monkeypatch.setattr(
        Agent, "_load_file", lambda self, name: setattr(self, "token", "t")
    )
    Agent()
    assert made.call_args.kwargs["stopping"] == agent_module.exit_event.is_set
    assert request.call_args.kwargs["stopping"] == agent_module.exit_event.is_set


# What each reads would only be sent apart from the round's payload, and no send
# of theirs starts after a stop.
@pytest.mark.parametrize("stopped", [False, True])
def test_a_stop_begins_no_reading_that_is_sent_apart(monkeypatch, stopped):
    agent = make_agent({"image_inventory": True})
    agent.image_inventory_uploader = MagicMock()
    agent.image_inventory_coordinator = MagicMock()
    agent.apt_state_worker = MagicMock()
    began = MagicMock()
    for name in ("packages_sync", "systemd_inventory_sync", "apply_rescan_requests"):
        monkeypatch.setattr(agent_module, name, getattr(began, name))
    began.attach_mock(agent.apt_state_worker.update, "apt_state")
    flag = agent_module.SignalFlag()
    monkeypatch.setattr(agent_module, "exit_event", flag)
    if stopped:
        flag.set()
    agent._handle_image_inventory({})
    agent._handle_apt_state({})
    agent._packages_sync_with_telemetry()
    agent._systemd_inventory_sync_with_telemetry()
    expected = [
        "apply_rescan_requests",
        "apt_state",
        "packages_sync",
        "systemd_inventory_sync",
    ]
    called = [c[0] for c in began.mock_calls if "__" not in c[0]]
    assert called == ([] if stopped else expected)
