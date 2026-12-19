"""request_options from the server's config (#286): a config the server
pushes can never stop the agent from sending, and a send's retry ladder never
outlasts SEND_LADDER_BUDGET, the bound the collection loop (and its systemd
watchdog) counts on."""

import json
import math
from threading import Event, Lock, local
from unittest.mock import MagicMock, patch

import pytest

import fivenines_agent.synchronizer as synchronizer_module
from fivenines_agent.synchronizer import (
    REQUEST_OPTIONS_DEFAULTS,
    SEND_LADDER_BUDGET,
    Synchronizer,
)


def _sync(options=None):
    sync = Synchronizer.__new__(Synchronizer)
    sync._stop_event = Event()
    sync.config_lock = Lock()
    sync._config_fetch_lock = Lock()
    sync.token = "t"
    sync.config = {
        "enabled": True,
        "request_options": dict(options or REQUEST_OPTIONS_DEFAULTS),
    }
    sync.queue = MagicMock()
    sync.static_data = {}
    sync._conn_local = local()
    return sync


def _conn(status, body):
    response = MagicMock()
    response.status = status
    response.read.return_value = body
    conn = MagicMock()
    conn.getresponse.return_value = response
    return conn


def _answer(config):
    return _conn(200, json.dumps({"config": config}).encode())


# Value: protects=#286 itself: a 200 /collect whose config has no
# request_options leaves every later send working; fails_when=send_metrics
# installs the config as is and _post indexes request_options (KeyError on
# every send, /collect, /packages, /logs, /image_packages,
# /systemd_inventory, until a restart); why_new=no test installed a config
# without request_options and then sent again; seam=get_conn; no_claim=the
# server's own config builder.
@pytest.mark.parametrize(
    "served",
    [
        {"enabled": True, "interval": 60},
        {"enabled": True, "request_options": None},
        {"enabled": True, "request_options": []},
        {"enabled": True, "request_options": {}},
        {"enabled": True, "request_options": {"retry": "3"}},
    ],
    ids=["absent", "null", "list", "empty", "string_retry"],
)
def test_a_config_without_valid_request_options_keeps_sending(monkeypatch, served):
    sync = _sync({"timeout": 7, "retry": 2, "retry_interval": 1})
    monkeypatch.setattr(sync, "get_conn", lambda: _answer(served))
    sync.send_metrics({"get_config": True})
    assert sync.config["request_options"] == {
        "timeout": 7,
        "retry": 2,
        "retry_interval": 1,
    }
    assert sync.config["enabled"] is True
    conn = _conn(200, b'{"status": "ok"}')
    sync._discard_conn()
    monkeypatch.setattr(sync, "get_conn", lambda: conn)
    assert sync.send_packages({"packages": []}) == {"status": "ok"}
    conn.request.assert_called_once()


# Value: protects=the per-field rules the founder set (#286): a value that is
# absent, of another type, a bool, NaN/Infinity or outside its domain keeps
# the current one; a value above its cap is brought down to the cap (10s,
# 5 attempts, 10s), as the collection interval is capped at a day, and a
# timeout under 1s is brought up to 1s (no connect ends in time under it);
# fails_when=a value Python's socket or Event.wait refuse is installed (no
# connection, or OverflowError), NaN retry makes zero attempts, a huge retry
# makes a send never end, or a too-large value is dropped instead of capped;
# why_new=nothing checked the values; seam=none; no_claim=the bounds are the
# founder's, not derived from the server.
@pytest.mark.parametrize(
    "field, value, want",
    [
        ("timeout", 3, 3),
        ("timeout", 2.5, 2.5),
        ("timeout", 1, 1),
        ("timeout", 1.0, 1.0),
        ("timeout", 0.5, 1),
        ("timeout", 0.001, 1),
        ("timeout", 5e-324, 1),
        ("timeout", 10, 10),
        ("timeout", 11, 10),
        ("timeout", 1e10, 10),
        ("timeout", 10**400, 10),
        ("timeout", 0, 7),
        ("timeout", -1, 7),
        ("timeout", math.inf, 7),
        ("timeout", math.nan, 7),
        ("timeout", True, 7),
        ("timeout", "5", 7),
        ("timeout", None, 7),
        ("retry", 1, 1),
        ("retry", 5, 5),
        ("retry", 4.0, 4),
        ("retry", 6, 5),
        ("retry", 10**9, 5),
        ("retry", 10**400, 5),
        ("retry", 0, 2),
        ("retry", -2, 2),
        ("retry", 2.5, 2),
        ("retry", 1e300, 5),
        ("retry", math.inf, 2),
        ("retry", math.nan, 2),
        ("retry", False, 2),
        ("retry", [3], 2),
        ("retry_interval", 0, 0),
        ("retry_interval", 0.5, 0.5),
        ("retry_interval", 10, 10),
        ("retry_interval", 60, 10),
        ("retry_interval", 10**400, 10),
        ("retry_interval", -0.5, 1),
        ("retry_interval", math.inf, 1),
        ("retry_interval", math.nan, 1),
        ("retry_interval", True, 1),
        ("retry_interval", {"s": 1}, 1),
    ],
)
def test_each_request_option_is_kept_capped_or_refused(field, value, want):
    current = {"timeout": 7, "retry": 2, "retry_interval": 1}
    received = dict(current)
    received[field] = value
    with patch.object(synchronizer_module, "log"):
        options = synchronizer_module.sanitize_request_options(received, current)
    assert options[field] == want
    assert type(options[field]) is type(want)


def test_the_installed_config_is_a_copy_with_sane_options(monkeypatch):
    served = {
        "enabled": True,
        "interval": 30,
        "request_options": {"timeout": 5, "retry": 3, "retry_interval": 0.5},
    }
    sync = _sync()
    monkeypatch.setattr(sync, "get_conn", lambda: _answer(served))
    sync.send_metrics({"get_config": True})
    assert sync.config == served


# Value: protects=the line the founder asked for: one per change of a
# received value that is refused or capped, never one per tick;
# fails_when=every config installed with the same bad value logs again (a
# line per tick), or a new bad value after a good one is not logged;
# why_new=nothing logged; seam=log; no_claim=the wording.
def test_a_refused_or_capped_value_is_logged_once_per_change(monkeypatch):
    sync = _sync()

    def serve(options):
        sync._discard_conn()
        monkeypatch.setattr(
            sync,
            "get_conn",
            lambda: _answer({"enabled": True, "request_options": options}),
        )
        with patch.object(synchronizer_module, "log") as mock_log:
            sync.send_metrics({"get_config": True})
        return [
            c.args[0] for c in mock_log.call_args_list if "request_options" in c.args[0]
        ]

    bad = {"timeout": 60, "retry": math.nan, "retry_interval": 0.5}
    lines = serve(bad)
    assert len(lines) == 1
    assert "timeout=60 capped at 10" in lines[0]
    assert "retry=nan refused" in lines[0]
    assert "retry_interval" not in lines[0]
    assert serve(dict(bad)) == []
    assert serve({"timeout": 5, "retry": 3, "retry_interval": 0.5}) == []
    assert len(serve(dict(bad))) == 1
    # A timeout too small to connect is raised to the floor, said once.
    tiny = {"timeout": 0.001, "retry": 3, "retry_interval": 0.5}
    lines = serve(tiny)
    assert len(lines) == 1
    assert "timeout=0.001 raised to 1" in lines[0]
    assert serve(dict(tiny)) == []
    assert sync.config["request_options"]["timeout"] == 1
    # The floor itself is used as sent, unsaid.
    for at_floor in (1, 1.0):
        assert serve({"timeout": at_floor, "retry": 3, "retry_interval": 0.5}) == []
        assert sync.config["request_options"]["timeout"] == at_floor
    lines = serve(None)
    assert lines == [
        "Synchronizer Error: the server's config request_options is not an "
        "object; keeping the current timeout, retry and retry_interval"
    ]
    assert serve(None) == []


def test_a_config_without_request_options_says_so():
    sync = _sync()
    sync._conn_local.conn = _answer({"enabled": True})
    with patch.object(synchronizer_module, "log") as mock_log:
        sync.send_metrics({"get_config": True})
    assert [
        c.args[0] for c in mock_log.call_args_list if "request_options" in c.args[0]
    ] == [
        "Synchronizer Error: the server's config has no request_options; "
        "keeping the current timeout, retry and retry_interval"
    ]


# Value: protects=each field is installed on its own: a refused field keeps
# its value while its siblings take the server's, and the next send runs
# with them; fails_when=one refused field throws away every field of the
# answer, or a capped one is installed uncapped; why_new=the field tests
# change one field at a time and the integration tests refuse them all;
# seam=get_conn; no_claim=the server's config builder.
def test_each_field_of_one_answer_is_installed_on_its_own(monkeypatch):
    sync = _sync({"timeout": 7, "retry": 2, "retry_interval": 1})
    served = {
        "enabled": True,
        "request_options": {"timeout": 12, "retry": "3", "retry_interval": 0.5},
    }
    monkeypatch.setattr(sync, "get_conn", lambda: _answer(served))
    with patch.object(synchronizer_module, "log"):
        sync.send_metrics({"get_config": True})
    assert sync.config["request_options"] == {
        "timeout": 10,
        "retry": 2,
        "retry_interval": 0.5,
    }
    # The next send runs this ladder: 2 attempts, the socket at 10s.
    failing = MagicMock()
    failing.request.side_effect = OSError("down")
    sync._discard_conn()
    monkeypatch.setattr(sync, "get_conn", lambda: failing)
    waits = []
    monkeypatch.setattr(
        sync._stop_event, "wait", lambda timeout=None: waits.append(timeout)
    )
    with patch.object(synchronizer_module, "log"):
        assert sync._post("/collect", {"x": 1}) is None
    assert failing.request.call_count == 2
    assert waits == [0.5, 1.0]
    failing.sock.settimeout.assert_called_with(10)


# Value: protects=a config is merged with the current request_options and
# installed under one hold of config_lock, so a config the collection loop
# installs meanwhile is never undone by a merge from the value before it;
# fails_when=the merge reads self.config outside the lock; why_new=no test
# checked the lock; seam=sanitize_request_options; no_claim=a real race.
class _RecordingLock:
    """config_lock, recording what each hold saw and left."""

    def __init__(self, sync):
        self.sync = sync
        self.held = False
        self.holds = []

    def __enter__(self):
        self.held = True
        self.holds.append({"entered_with": self.sync.config})

    def __exit__(self, *_exc):
        self.holds[-1]["left_with"] = self.sync.config
        self.held = False


def test_the_merge_and_the_install_hold_one_lock(monkeypatch):
    sync = _sync()
    before = sync.config
    lock = _RecordingLock(sync)
    sync.config_lock = lock
    merged_under_lock = []
    real = synchronizer_module.sanitize_request_options

    def sanitize(received, current, problems=None):
        merged_under_lock.append(lock.held)
        # The current values are read inside the hold.
        assert current is lock.holds[-1]["entered_with"]["request_options"]
        return real(received, current, problems)

    monkeypatch.setattr(synchronizer_module, "sanitize_request_options", sanitize)
    monkeypatch.setattr(sync, "get_conn", lambda: _answer({"enabled": True}))
    with patch.object(synchronizer_module, "log"):
        sync.send_metrics({"get_config": True})
    assert merged_under_lock == [True]
    # One hold reads the current config and installs the new one.
    assert len(lock.holds) == 1
    assert lock.holds[0]["entered_with"] is before
    assert lock.holds[0]["left_with"] is sync.config is not before


# Value: protects=a refused value is logged by its type, never copied: the
# server's config also carries credentials, and one pasted into the wrong
# field must not reach the journal; a number is quoted, a huge one by its
# length; fails_when=the line quotes repr() of what the server sent (a
# dict with a password, a string); why_new=the log test uses numbers only;
# seam=sanitize_request_options; no_claim=logs.redact.
@pytest.mark.parametrize(
    "value, shown",
    [
        ({"password": "hunter22"}, "<dict>"),
        ("s3cret-token", "<str>"),
        ([1, 2], "<list>"),
        (None, "<NoneType>"),
        (True, "True"),
        (60, "60"),
        (math.inf, "inf"),
        (10**40, "<int of 41 digits>"),
    ],
)
def test_a_refused_value_is_shown_without_its_content(value, shown):
    problems = []
    synchronizer_module.sanitize_request_options(
        {"timeout": value, "retry": 3, "retry_interval": 1},
        dict(REQUEST_OPTIONS_DEFAULTS),
        problems,
    )
    assert problems[0][:2] == ("timeout", shown)
    if not isinstance(value, dict):
        problems = []
        synchronizer_module.sanitize_request_options(
            value, dict(REQUEST_OPTIONS_DEFAULTS), problems
        )
        assert problems == [(None, shown, None)]


# --- the retry ladder ---


class _Clock:
    """A monotonic clock that moves only when the code under test waits."""

    def __init__(self):
        self.now = 1000.0

    def monotonic(self):
        return self.now


def _ladder(monkeypatch, options, attempt_takes, fail=True):
    """Run one failing _post under a fake clock. Returns (attempt start
    times relative to the ladder's start, sleeps)."""
    clock = _Clock()
    fake_time = MagicMock()
    fake_time.monotonic = clock.monotonic
    monkeypatch.setattr(synchronizer_module, "time", fake_time)
    sync = _sync(options)
    started, sleeps = [], []
    t0 = clock.now

    def get_conn():
        started.append(clock.now - t0)
        clock.now += attempt_takes
        if fail:
            return None
        return _conn(200, b"{}")

    def wait(timeout=None):
        sleeps.append(timeout)
        clock.now += timeout
        return False

    monkeypatch.setattr(sync, "get_conn", get_conn)
    monkeypatch.setattr(sync._stop_event, "wait", wait)
    with patch.object(synchronizer_module, "log"):
        result = sync._post("/collect", {"x": 1})
    assert (result is None) == fail
    return started, sleeps


# Value: protects=point 3 of the founder's decision: the agent's defaults
# (5/3/5) and what the server sends today (5/3/0.5) give exactly the ladder
# they gave before the budget (3 attempts, sleeps n * retry_interval), whether
# an attempt fails at once or takes its whole timeout; fails_when=the budget
# check cuts an attempt or a sleep of today's ladders (an off-by-one at
# exactly 45s); why_new=the budget is new; seam=time, get_conn, the stop
# event's wait; no_claim=real sockets.
@pytest.mark.parametrize(
    "options, sleeps",
    [
        ({"timeout": 5, "retry": 3, "retry_interval": 5}, [5, 10, 15]),
        ({"timeout": 5, "retry": 3, "retry_interval": 0.5}, [0.5, 1.0, 1.5]),
    ],
    ids=["defaults", "server_today"],
)
@pytest.mark.parametrize("attempt_takes", [0, 5])
def test_todays_ladders_are_unchanged(monkeypatch, options, sleeps, attempt_takes):
    started, waited = _ladder(monkeypatch, options, attempt_takes)
    assert len(started) == 3
    assert waited == sleeps


# Value: protects=point 2: no attempt starts unless its timeout fits before
# SEND_LADDER_BUDGET and every sleep is cut to what is left, so the capped
# options (10/5/10, 5 attempts of 10s plus sleeps of 10..50s, ~200s) end
# within the budget; fails_when=the ladder runs its 5 attempts (a synchronous
# send on the collection loop then outlasts WatchdogSec=90); why_new=the
# budget is new; seam=time, get_conn, wait; no_claim=an attempt that outlasts
# its own timeout (IPv4 then IPv6 connect, TLS, response).
def test_the_capped_ladder_ends_within_the_budget(monkeypatch):
    started, waited = _ladder(
        monkeypatch, {"timeout": 10, "retry": 5, "retry_interval": 10}, 10
    )
    # 0 + 10 -> sleep 10 -> 20 + 10 -> sleep 15 (cut from 20) -> 45, and no
    # third attempt: it would end at 55.
    assert started == [0, 20]
    assert waited == [10, 15]
    assert started[-1] + 10 <= SEND_LADDER_BUDGET
    assert sum(waited) + 10 * len(started) <= SEND_LADDER_BUDGET


def test_a_sleep_is_cut_to_what_is_left_of_the_budget(monkeypatch):
    # An attempt that overran its timeout leaves nothing: no sleep longer
    # than what is left, and nothing at all once the budget is spent.
    started, waited = _ladder(
        monkeypatch, {"timeout": 1, "retry": 5, "retry_interval": 1}, 46
    )
    assert started == [0]
    assert waited == [0]


def test_a_successful_send_is_unaffected(monkeypatch):
    started, waited = _ladder(
        monkeypatch, {"timeout": 5, "retry": 3, "retry_interval": 5}, 1, fail=False
    )
    assert started == [0]
    assert waited == []


# Value: protects=the get_config wait is the ladder's own budget, one
# constant; fails_when=the two drift apart (the loop waits less than a
# startup ladder can take, or more than the watchdog allows); why_new=the
# constant is new; seam=_fetch_config_once; no_claim=none.
@patch.object(Synchronizer, "_fetch_config_once")
def test_get_config_waits_one_ladder(mock_fetch):
    sync = _sync()
    sync.config["enabled"] = None
    sync.get_config()
    mock_fetch.assert_called_once_with(wait_timeout=SEND_LADDER_BUDGET)


# Value: protects=a config without "enabled" (same family as #286) reads as
# not fetched yet, never raises out of the collection loop; fails_when=
# get_config or _fetch_config_once index config["enabled"] (KeyError ends
# Agent.run, exit 1, and the restarted agent fetches the same config:
# a restart loop that never collects); why_new=no config without enabled was
# tested; seam=get_conn; no_claim=what the loop does with it (disabled).
def test_a_config_without_enabled_never_raises(monkeypatch):
    sync = _sync()
    sync.config["enabled"] = None
    served = {"interval": 60}
    monkeypatch.setattr(sync, "get_conn", lambda: _answer(served))
    config = sync.get_config()
    assert "enabled" not in config
    calls = []
    monkeypatch.setattr(sync, "send_metrics", lambda data: calls.append(data))
    assert sync.get_config() is config
    assert len(calls) == 1
    sync._fetch_config_once()
    assert len(calls) == 2


# Value: protects=an attempt whose timeout ends exactly at the budget still
# runs (the check is "ends past the budget", not "reaches it");
# fails_when=the fits check becomes >=, cutting a third attempt at 35+10=45;
# why_new=no other ladder lands on the boundary; seam=time, get_conn, wait;
# no_claim=real sockets.
def test_an_attempt_ending_exactly_at_the_budget_runs(monkeypatch):
    started, waited = _ladder(
        monkeypatch, {"timeout": 10, "retry": 5, "retry_interval": 5}, 10
    )
    assert started == [0, 15, 35]
    assert waited == [5, 10, 0]


# Value: protects=the free rebuild of a stale kept-alive connection is
# budget-checked too (it consumes no retry); fails_when=the budget check sits
# below the rebuild's continue, so a stale socket found late starts one more
# attempt past the budget; why_new=no ladder test reused a connection;
# seam=time, get_conn; no_claim=a real server closing the socket.
def test_a_stale_connection_rebuild_respects_the_budget(monkeypatch):
    clock = _Clock()
    fake_time = MagicMock()
    fake_time.monotonic = clock.monotonic
    monkeypatch.setattr(synchronizer_module, "time", fake_time)
    sync = _sync({"timeout": 10, "retry": 5, "retry_interval": 10})
    erroring = _conn(500, b"busy")

    def answer_500(*_args):
        clock.now += 20
        return erroring.getresponse.return_value

    def stale(*_args):
        clock.now += 10
        raise ConnectionResetError("closed by the server")

    erroring.getresponse.side_effect = answer_500
    connects = []

    def get_conn():
        connects.append(clock.now)
        return erroring

    def wait(timeout=None):
        clock.now += timeout
        erroring.request.side_effect = stale
        return False

    monkeypatch.setattr(sync, "get_conn", get_conn)
    monkeypatch.setattr(sync._stop_event, "wait", wait)
    with patch.object(synchronizer_module, "log"):
        assert sync._post("/collect", {"x": 1}) is None
    # 0: a 500 after 20s keeps the connection; sleep 10 -> 30: the reused
    # socket fails stale at 40, before any status. A rebuild would end at
    # 50, past the budget: no second connect.
    assert connects == [1000.0]
    assert clock.now - 1000.0 == 40


# Value: protects=a connection made under an earlier config's timeout runs
# this ladder's attempt at this ladder's timeout, the one the budget check
# counts on; fails_when=a cached socket keeps its 10s timeout after a config
# lowered it to 1, so an attempt the budget admitted at 42s ends at 52s;
# why_new=no ladder test reused a connection across configs; seam=the
# cached connection; no_claim=a real socket.
def test_a_reused_connection_takes_the_ladders_timeout():
    sync = _sync({"timeout": 1, "retry": 1, "retry_interval": 0})
    conn = _conn(200, b"{}")
    conn.timeout = 10
    sync._conn_local.conn = conn
    with patch.object(synchronizer_module, "log"):
        assert sync._post("/collect", {"x": 1}) == {}
    assert conn.timeout == 1
    conn.sock.settimeout.assert_called_once_with(1)


# Value: protects=the backoff sleep is cut to what is left of the budget
# AFTER the retry's log lines, so a stdout that blocks (journal or pipe
# backpressure) cannot stretch the ladder past SEND_LADDER_BUDGET;
# fails_when=the sleep is computed before the log line; why_new=the other
# ladder tests silence log; seam=time, get_conn, log; no_claim=a real
# blocked stdout.
def test_a_slow_log_line_does_not_stretch_the_ladder(monkeypatch):
    clock = _Clock()
    fake_time = MagicMock()
    fake_time.monotonic = clock.monotonic
    monkeypatch.setattr(synchronizer_module, "time", fake_time)
    sync = _sync({"timeout": 10, "retry": 5, "retry_interval": 10})

    def get_conn():
        clock.now += 10
        return None

    def wait(timeout=None):
        clock.now += timeout
        return False

    def slow_log(*_args, **_kwargs):
        clock.now += 0.5

    monkeypatch.setattr(sync, "get_conn", get_conn)
    monkeypatch.setattr(sync._stop_event, "wait", wait)
    monkeypatch.setattr(synchronizer_module, "log", slow_log)
    t0 = clock.now
    assert sync._post("/collect", {"x": 1}) is None
    # The ladder's last sleep ends at the budget; only the giving-up line
    # comes after it.
    assert clock.now - t0 <= SEND_LADDER_BUDGET + 0.5


# Value: protects=the retry line says the wait the agent will make (cut to
# the budget), not the nominal backoff; fails_when=the line quotes
# retry_interval * try_count (a 20s retry announced, 15s waited);
# why_new=the ladder tests silence log; seam=time, get_conn, log;
# no_claim=the wording beyond the number.
def test_the_retry_line_names_the_wait_made(monkeypatch):
    clock = _Clock()
    fake_time = MagicMock()
    fake_time.monotonic = clock.monotonic
    monkeypatch.setattr(synchronizer_module, "time", fake_time)
    sync = _sync({"timeout": 10, "retry": 5, "retry_interval": 10})
    waits = []

    def get_conn():
        clock.now += 10
        return None

    def wait(timeout=None):
        waits.append(timeout)
        clock.now += timeout
        return False

    monkeypatch.setattr(sync, "get_conn", get_conn)
    monkeypatch.setattr(sync._stop_event, "wait", wait)
    with patch.object(synchronizer_module, "log") as mock_log:
        assert sync._post("/collect", {"x": 1}) is None
    said = [
        c.args[0] for c in mock_log.call_args_list if c.args[0].startswith("Retrying")
    ]
    assert waits == [10, 15]
    # The last wait is what was left of the budget (a float clock).
    assert said == ["Retrying in 10 seconds", "Retrying in 15.0 seconds"]
