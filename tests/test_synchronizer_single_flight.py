"""Tests for the single-flight get_config fetch guard (_fetch_config_once).

Two call sites can request the config while self.token is still an
enrollment token: the synchronizer thread's startup fetch (run) and the main
loop (get_config). Without the guard both fire concurrently on every fresh
bulk install and enroll the same machine twice, minting a duplicate host.
These tests pin the guard's contract: exactly one fetch in flight, the
losing caller returns immediately (never stacks a second retry ladder in
front of the systemd watchdog), and a failed fetch can retry later (one in
flight, not one ever).
"""

import errno
import io
import threading
import time
import uuid
from threading import Event, Lock
from unittest.mock import MagicMock, patch

import pytest

from fivenines_agent import packages, synchronizer, systemd
from fivenines_agent.synchronization_queue import SynchronizationQueue
from fivenines_agent.synchronizer import QueuedPayload, Synchronizer


def make_synchronizer():
    """Create a Synchronizer with a mock queue, without starting the thread."""
    queue = MagicMock()
    sync = Synchronizer.__new__(Synchronizer)
    sync._stop_event = Event()
    sync.config_lock = Lock()
    sync._config_fetch_lock = Lock()
    sync.token = "enrollment-token"
    sync.config = {
        "enabled": None,
        "request_options": {"timeout": 5, "retry": 3, "retry_interval": 0},
    }
    sync.queue = queue
    sync.static_data = {"uname": {"node": "test"}}
    return sync


@patch.object(Synchronizer, "send_metrics")
def test_concurrent_fetches_send_one_request(mock_send):
    """While one fetch is in flight, a second caller returns without firing."""
    sync = make_synchronizer()
    in_flight = Event()
    release = Event()

    def slow_send(data):
        in_flight.set()
        release.wait(timeout=5)

    mock_send.side_effect = slow_send

    t = threading.Thread(target=sync._fetch_config_once)
    t.start()
    assert in_flight.wait(timeout=5)

    sync._fetch_config_once()
    assert mock_send.call_count == 1

    release.set()
    t.join(timeout=5)
    assert not t.is_alive()
    assert mock_send.call_count == 1


@patch.object(Synchronizer, "send_metrics")
def test_fetch_skipped_when_config_already_fetched(mock_send):
    """The recheck under config_lock skips the fetch once a config landed,
    even a disabled one (enabled False is a fetched config, None is not)."""
    sync = make_synchronizer()
    sync.config = {"enabled": False}
    sync._fetch_config_once()
    mock_send.assert_not_called()


@patch.object(Synchronizer, "send_metrics")
def test_failed_fetch_can_retry(mock_send):
    """One in flight, not one ever: a failed fetch releases the guard."""
    sync = make_synchronizer()
    sync._fetch_config_once()  # send_metrics no-op -> config stays None
    sync._fetch_config_once()
    assert mock_send.call_count == 2


@patch.object(Synchronizer, "send_metrics")
def test_fetch_sends_get_config_with_static_data(mock_send):
    sync = make_synchronizer()
    sync._fetch_config_once()
    mock_send.assert_called_once_with({"get_config": True, "uname": {"node": "test"}})


@patch.object(Synchronizer, "send_metrics")
def test_get_config_waits_for_inflight_fetch_but_never_fetches(mock_send):
    """With a fetch in flight elsewhere, get_config waits for it (so a
    healthy startup ticks as soon as the config lands) but NEVER runs its
    own fetch in the same call, even when the in-flight one failed --
    stacking a wait plus a fresh retry ladder in one loop iteration could
    outlast the systemd watchdog."""
    sync = make_synchronizer()
    assert sync._config_fetch_lock.acquire(blocking=False)
    results = []
    t = threading.Thread(target=lambda: results.append(sync.get_config()))
    t.start()
    t.join(timeout=0.2)
    assert t.is_alive()  # waiting on the in-flight fetch

    # The in-flight fetch finishes WITHOUT populating the config (failure):
    # the waiter must give up without firing a second request.
    sync._config_fetch_lock.release()
    t.join(timeout=5)
    assert not t.is_alive()
    assert results[0]["enabled"] is None
    mock_send.assert_not_called()


@patch.object(Synchronizer, "send_metrics")
def test_waiter_gives_up_after_bounded_timeout(mock_send):
    """A waiter with wait_timeout returns once the bound expires, without
    fetching, even while the other fetch is still in flight."""
    sync = make_synchronizer()
    assert sync._config_fetch_lock.acquire(blocking=False)
    try:
        start = time.monotonic()
        sync._fetch_config_once(wait_timeout=0.1)
        assert time.monotonic() - start < 5
        mock_send.assert_not_called()
    finally:
        sync._config_fetch_lock.release()


@patch.object(Synchronizer, "send_metrics")
def test_get_config_returns_config_fetched_by_inflight_winner(mock_send):
    """Happy path: while the startup fetch is in flight, get_config waits
    and returns the config that fetch produced -- exactly one request."""
    sync = make_synchronizer()
    started = Event()
    release = Event()

    def slow_send(data):
        started.set()
        release.wait(timeout=5)
        with sync.config_lock:
            sync.config = {"enabled": True, "interval": 60}

    mock_send.side_effect = slow_send

    t = threading.Thread(target=sync._fetch_config_once)
    t.start()
    assert started.wait(timeout=5)

    results = []
    waiter = threading.Thread(target=lambda: results.append(sync.get_config()))
    waiter.start()
    release.set()
    t.join(timeout=5)
    waiter.join(timeout=5)
    assert not waiter.is_alive()
    assert results[0] == {"enabled": True, "interval": 60}
    assert mock_send.call_count == 1


@patch.object(Synchronizer, "_fetch_config_once")
def test_run_startup_fetch_goes_through_the_guard(mock_fetch):
    """run() must not fire send_metrics directly: its startup fetch shares
    the single-flight guard with get_config."""
    sync = make_synchronizer()
    sync._stop_event.set()  # skip the queue drain loop
    sync.run()
    mock_fetch.assert_called_once()
    # A stop asked while the agent was starting: nothing to fetch it for.
    sync.stopping = lambda: True
    sync.run()
    mock_fetch.assert_called_once()


@patch.object(Synchronizer, "send_metrics")
def test_a_stop_ends_the_wait_for_the_fetch_in_flight(mock_send):
    """#443: a server that never answers held the stop for the whole wait."""
    sync = make_synchronizer()
    stopping = Event()
    looks, looked = [], Event()

    def look():
        looks.append(1)
        if len(looks) == 3:  # in the wait, whatever was looked at before it
            looked.set()
        return stopping.is_set()

    sync.stopping = look
    waiter = threading.Thread(target=sync.get_config)
    with sync._config_fetch_lock:
        waiter.start()
        assert looked.wait(10) and waiter.is_alive()
        stopping.set()
        waiter.join(timeout=10)
        assert not waiter.is_alive()
    mock_send.assert_not_called()


def attempts_after_a_stop(sync, stop_during, stale=False):
    """How many times the ladder of three tries when the stop comes during
    the attempt number `stop_during`; `stale`, when the first one is made on a
    connection that the server had closed."""
    sync.link = None
    stopping = Event()
    sync.stopping = stopping.is_set
    sync._conn_local = threading.local()
    tried = []

    def down():
        tried.append(1)
        if len(tried) == stop_during:
            stopping.set()
        raise OSError("down")

    sync.get_conn = down
    sync._has_cached_conn = lambda: stale and not tried
    assert sync._post("/collect", {"get_config": True}) is None
    return len(tried)


def test_a_stop_ends_the_attempts_of_every_thread_but_the_senders():
    assert attempts_after_a_stop(make_synchronizer(), 0) == 3
    assert attempts_after_a_stop(make_synchronizer(), 1) == 1
    assert attempts_after_a_stop(make_synchronizer(), 2) == 2
    # The sender's own, which carry the round finished after the signal, go on
    # until Agent._cleanup stops it. A config request it sends does not.
    sync = make_synchronizer()
    with patch("fivenines_agent.synchronizer.current_thread", return_value=sync):
        assert attempts_after_a_stop(sync, 1) == 1
    sync._sending_a_round = True
    # Another thread's do not either, whatever the sender is at.
    assert attempts_after_a_stop(sync, 1) == 1
    with patch("fivenines_agent.synchronizer.current_thread", return_value=sync):
        assert attempts_after_a_stop(sync, 1) == 3


# Value: protects=a stop asked before the round's inventories costs none of the
# time its payload has left, and what was not sent is sent by the next agent;
# fails_when=the first attempt is made without a look, or a send that was never
# tried reads as done; why_new=found by a review; seam=the units and packages
# are the test's; no_claim=the sender's own payload, tested below.
def test_no_send_of_the_loop_starts_after_a_stop(monkeypatch):
    sync = make_synchronizer()
    sync.stopping = lambda: True
    sync._conn_local = threading.local()
    sync.get_conn = MagicMock()
    sync._has_cached_conn = lambda: False

    monkeypatch.setattr(packages, "_refresh", {"completed": None, "read_for": None})
    monkeypatch.setattr(
        packages, "get_installed_packages", lambda: [{"name": "a", "version": "1"}]
    )
    monkeypatch.setattr(packages, "get_distro", lambda: "debian:12")
    config = {"packages": {"scan": True, "refresh": "asked"}}
    packages.packages_sync(config, sync.send_packages)
    # Read, not sent: the token still waits for its answer.
    assert packages._refresh == {"completed": None, "read_for": "asked"}

    collector = systemd.SystemdCollector()
    monkeypatch.setattr(systemd.SystemdCollector, "_last_local_inventory_hash", None)
    monkeypatch.setattr(collector, "snapshot_inventory", lambda: ({"a": 1}, "h", []))
    sent = collector.inventory_sync(
        {"systemd": {"scan": True}}, sync.send_systemd_inventory
    )
    assert sent is False
    assert systemd.SystemdCollector._last_local_inventory_hash is None

    sync.get_conn.assert_not_called()


def test_a_stale_connection_is_not_rebuilt_after_a_stop():
    """It costs no try, so the look after a failed one never saw the stop."""
    assert attempts_after_a_stop(make_synchronizer(), 0, stale=True) == 4
    assert attempts_after_a_stop(make_synchronizer(), 1, stale=True) == 1


def test_the_senders_last_payload_still_gets_its_connection_rebuilt():
    sync = make_synchronizer()
    sync._stop_event.set()
    sync._sending_a_round = True
    with patch("fivenines_agent.synchronizer.current_thread", return_value=sync):
        assert attempts_after_a_stop(sync, 0) == 1
        assert attempts_after_a_stop(sync, 0, stale=True) == 2


# Value: protects=the last round's payload has all the time a stop leaves the sender;
# fails_when=a config request the loop queued before it is tried after the stop;
# why_new=found by a review (#443); seam=the connection fails at once;
# no_claim=an attempt under way when the stop comes.
def test_after_a_stop_the_sender_tries_its_payload_and_no_config_request():
    sync = Synchronizer("token", SynchronizationQueue(), {})
    sync._fetch_config_once = MagicMock()
    sync.config["request_options"] = {"timeout": 5, "retry": 3, "retry_interval": 0}
    sent, tried = sync.send_metrics, []
    sync.get_conn = lambda: tried.append(sending[-1])
    sending = []
    sync.send_metrics = lambda data: (sending.append(data), sent(data))
    payload, request = QueuedPayload(b"last", 0.0), {"get_config": True}
    for data in (payload, request, payload):
        sync.queue.put(data)
    sync._stop_event.set()
    sync.start()
    sync.join(timeout=10)
    assert not sync.is_alive()
    assert sending == [payload, request, payload] and tried == [payload, payload]


# Value: protects=the last round's payload has all the time a stop leaves the sender;
# fails_when=an earlier one is tried again on a look at the stop made before a line
# that held the sender; why_new=found by a review; seam=the server's answers and
# stdout are the test's; no_claim=a stdout that never goes on.
@pytest.mark.parametrize("status, before", [(401, 3), (500, 1)])
def test_no_attempt_begins_on_a_look_older_than_a_line_that_took_long(
    monkeypatch, status, before
):
    sync = Synchronizer("token", SynchronizationQueue(), {})
    sync._fetch_config_once = MagicMock()
    sync.config["request_options"] = {"timeout": 5, "retry": 3, "retry_interval": 0}
    sent, tried, sending = sync.send_metrics, [], []
    sync.send_metrics = lambda data: (sending.append(data), sent(data))
    answer = MagicMock(status=status)
    answer.read.return_value = b"x"
    sync._has_cached_conn = lambda: False
    sync._acquire_conn = MagicMock()
    sync._acquire_conn.return_value.getresponse = lambda: (
        tried.append(sending[-1]) or answer
    )
    stalled, goes_on = Event(), Event()

    class Stdout(io.StringIO):
        def write(self, text):
            if "attempt 1 of 3" in text and not stalled.is_set():
                stalled.set()
                goes_on.wait(20)
            return len(text)

    monkeypatch.setattr("sys.stdout", Stdout())
    earlier, last = QueuedPayload(b"earlier", 0.0), QueuedPayload(b"last", 0.0)
    sync.queue.put(earlier)
    sync.start()
    assert stalled.wait(20)
    sync.queue.put(last)
    sync.stop()
    goes_on.set()
    sync.join(20)
    assert not sync.is_alive()
    assert tried == [earlier] * before + [last]


def test_an_errors_shutdown_ends_the_attempts_of_the_other_threads_too():
    """No stop signal then, and nothing to wait between two attempts."""
    sync = make_synchronizer()
    assert sync.config["request_options"]["retry_interval"] == 0
    assert attempts_after_a_stop(sync, 0) == 3
    sync._stop_event.set()
    assert attempts_after_a_stop(sync, 0) == 0


def test_a_stop_ends_the_rest_between_two_attempts():
    sync = make_synchronizer()
    stopping = Event()
    sync.stopping = stopping.is_set
    before = time.monotonic()
    threading.Timer(0.1, stopping.set).start()
    assert sync._rest(60) is True
    sync.stopping = lambda: False
    threading.Timer(0.1, sync._stop_event.set).start()
    assert sync._rest(60) is True
    assert time.monotonic() - before < 30
    sync._stop_event.clear()
    before = time.monotonic()
    assert sync._rest(0.3) is False
    assert time.monotonic() - before >= 0.28


HOST_TOKEN = str(uuid.UUID(int=1))


# Value: protects=a stop waits for the answer that carries a new host's token, or
# the first config when an update request is on disk (`for_config`), and for
# nothing else; fails_when=the wait is for a fetch no attempt of which is
# under way, or an agent with its own token waits; why_new=found by a review
# (#443); seam=the attempts are the test's, on the sender's real thread;
# no_claim=how long one attempt takes: the stop's own limit holds over it.
@pytest.mark.parametrize("answers", [True, False])
@pytest.mark.parametrize("enrolling", [True, False])
def test_a_stop_waits_for_the_enrollment_under_way_and_no_other(enrolling, answers):
    token = "e" * 64 if enrolling else HOST_TOKEN
    sync = Synchronizer(token, MagicMock(), {})
    # Long, so that a second attempt would come long after the test.
    sync.config["request_options"] = {"timeout": 5, "retry": 3, "retry_interval": 9}
    stopping, trying, end = Event(), Event(), Event()
    sync.stopping = stopping.is_set
    tried = []

    def attempt():
        tried.append(1)
        trying.set()
        assert end.wait(20)
        if answers:
            sync.token = HOST_TOKEN
        raise OSError("down")

    sync.get_conn = attempt
    sync.queue.get.side_effect = lambda: stopping.wait(20) and sync.stop()
    sync.queue.empty.return_value = True
    sync.start()
    assert trying.wait(20)
    stopping.set()
    asked = {} if enrolling else {"for_config": True}
    waiter = threading.Thread(target=sync.finish_enrollment, kwargs=asked)
    waiter.start()
    waiter.join(0.5)
    assert waiter.is_alive()
    before = time.monotonic()
    end.set()
    waiter.join(20)
    assert not waiter.is_alive() and time.monotonic() - before < 5
    assert tried == [1]
    sync.join(20)
    assert not sync.is_alive()


@pytest.mark.parametrize("for_config", [False, True])
def test_an_agent_with_its_own_token_waits_for_no_fetch_at_its_stop(for_config):
    """Nor one that has a config already, whatever request is on its disk."""
    sync = make_synchronizer()
    with sync._config_fetch_lock:
        sync.token = HOST_TOKEN
        if for_config:
            sync.config["enabled"] = False
        asked = {"for_config": True} if for_config else {}
        waiter = threading.Thread(target=sync.finish_enrollment, kwargs=asked)
        waiter.start()
        waiter.join(20)
        assert not waiter.is_alive()


def test_the_wait_for_an_enrollment_has_a_limit_of_its_own(monkeypatch):
    """For an agent without the thread that counts the stop's."""
    monkeypatch.setattr(synchronizer, "SEND_LADDER_BUDGET", 0.2)
    sync = make_synchronizer()
    with sync._config_fetch_lock:
        waiter = threading.Thread(target=sync.finish_enrollment)
        waiter.start()
        waiter.join(20)
        assert not waiter.is_alive()
    sync.finish_enrollment()
    assert sync._config_fetch_lock.acquire(blocking=False)


# Value: protects=a stop that comes while the new host's token is being written
# waits for that write, and an agent with its own token waits for no rotation of
# it; fails_when=the token in memory alone decides, or a rotation counts as a save;
# why_new=found by a review (#443); seam=the write is the test's, on a thread
# that fetches for real; no_claim=a write that never ends: the stop's limit holds.
@pytest.mark.parametrize("fails", [False, True])
@pytest.mark.parametrize("own", [False, True])
def test_a_stop_waits_for_a_new_hosts_token_to_be_saved(monkeypatch, own, fails):
    old = HOST_TOKEN if own else "e" * 64
    new = str(uuid.UUID(int=2))
    sync = Synchronizer(old, MagicMock(), {})
    sync._post = lambda *_a, **_k: {"config": {"enabled": True}, "token": new}
    saving, end = Event(), Event()

    def save(_path, data, **_kwargs):
        assert data == new.encode()
        saving.set()
        assert end.wait(20)
        if fails:
            raise OSError(errno.ENOSPC, "No space left on device")

    monkeypatch.setattr(synchronizer, "replace_file", save)
    fetch = threading.Thread(target=sync._fetch_config_once)
    fetch.start()
    assert saving.wait(20)
    assert sync.token == new  # every other thread sends with it already
    waiter = threading.Thread(target=sync.finish_enrollment)
    waiter.start()
    waiter.join(20 if own else 0.5)
    assert waiter.is_alive() is not own
    # The fetch gives its lock back whatever became of the save: that ends the
    # wait, long before its own limit, on a full disk too.
    before = time.monotonic()
    end.set()
    waiter.join(20)
    assert not waiter.is_alive() and time.monotonic() - before < 5
    fetch.join(20)
    # Nothing is left to wait for, whoever holds the lock.
    with sync._config_fetch_lock:
        before = time.monotonic()
        sync.finish_enrollment()
        assert time.monotonic() - before < 5


def test_the_synchronizer_asks_the_agent_whether_it_stops():
    assert Synchronizer("token", MagicMock()).stopping() is False
    assert Synchronizer("token", MagicMock(), stopping=lambda: True).stopping() is True


def _stdout_nobody_reads(monkeypatch, sync):
    """Its lines, and whether each came while the config's lock was held."""
    lines = []

    class Stdout(io.StringIO):
        def write(self, text):
            if text.strip():
                lines.append((text.rpartition("] ")[2], sync.config_lock.locked()))
            return len(text)

    monkeypatch.setattr("sys.stdout", Stdout())
    return lines


def test_a_look_at_the_config_keeps_it_and_asks_the_server_nothing(monkeypatch):
    """Not even for a first config: a stop that looks waits for none here."""
    sync = Synchronizer("token", MagicMock(), {})
    sync._fetch_config_once = MagicMock()

    def look(config):
        assert config is sync.config and config["enabled"] is None
        assert sync.config_lock.locked()  # no other is installed meanwhile
        synchronizer.log("a line")
        return "seen"

    lines = _stdout_nobody_reads(monkeypatch, sync)
    assert sync.with_config(look) == "seen"
    assert lines == [("a line", False)]
    assert not sync.config_lock.locked()
    sync._fetch_config_once.assert_not_called()


# Value: protects=the config, its token and the sender, whatever is done before a
# config is installed; fails_when=that comes after the install, without the lock,
# or what it raises gets out; why_new=the update request is set there (#443);
# seam=the answer is the test's; no_claim=one that never returns.
@pytest.mark.parametrize("raises", [False, True])
def test_a_config_is_told_of_before_it_is_installed_and_installed_whatever_comes(
    tmp_path, monkeypatch, raises
):
    class Unsayable(Exception):
        def __str__(self):
            raise ValueError("no words")

    monkeypatch.setenv("CONFIG_DIR", str(tmp_path))
    told = []

    def before_install(config):
        told.append((config, (tmp_path / "TOKEN").read_text()))
        assert sync.config["enabled"] is None and sync.config_lock.locked()
        synchronizer.log("a line")
        if raises:
            raise Unsayable

    sync = Synchronizer("token", MagicMock(), {}, before_install=before_install)
    saved = str(uuid.UUID(int=3))
    answer = {"config": {"enabled": True, "agent_update": None}, "token": saved}
    sync._post = lambda *_args, **_kwargs: answer
    lines = _stdout_nobody_reads(monkeypatch, sync)
    sync.send_metrics({"get_config": True})
    # Its token first: the server gives a new host's once.
    assert told == [(sync.config, saved)] and sync.config["enabled"] is True
    assert (tmp_path / "TOKEN").read_text() == sync.token == saved
    assert not sync.config_lock.locked()
    assert ("a line", False) in lines and True not in [held for _, held in lines]
    said = "Synchronizer Error: before_install: Unsayable" in [
        text for text, _ in lines
    ]
    assert said is raises


@pytest.mark.parametrize("collect", [False, True])
def test_the_time_of_a_send_that_brings_no_config_is_said_at_once(monkeypatch, collect):
    """Of a 200 that is no JSON too (a bare address, a proxy's page), once per
    attempt: ci/test-distro.sh reads these lines with a time limit."""
    sync = make_synchronizer()
    sync.link, sync._conn_local = None, threading.local()
    answer = MagicMock(status=200)
    answer.read.return_value = b"an address\n" if collect else b"{}"
    sync._acquire_conn = MagicMock()
    sync._acquire_conn.return_value.getresponse.return_value = answer
    monkeypatch.setenv("LOG_LEVEL", "debug")
    lines = _stdout_nobody_reads(monkeypatch, sync)
    if collect:
        sync._rest = lambda _seconds: lines.append(("rest", False))
        sync.send_metrics({"get_config": True})
    else:
        assert sync.send_logs({}) == {}
    said = [t for t, _ in lines if t.startswith(("Sync t", "Synch", "rest"))]
    attempt = ["Sync time", "Synchroni", "rest"] if collect else ["Sync time"]
    assert [t[:9] for t in said] == attempt * (3 if collect else 1)
