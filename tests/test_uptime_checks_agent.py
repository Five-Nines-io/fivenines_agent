"""After a cut of the instance's own network, two old failures must not reach
the server one behind the other: the two cases of docs/designs/agent-checks.md
section 5 (server repo), on a whole agent (#494).

The agent is real: its loop, its scheduler, its synchronizer and its retry
ladder, against a local HTTP server. Only the ping and the network's state are
the test's. Each case runs twice: as shipped, one old failure arrives; with
the third rule off (Link.unanswered does nothing), two do, which shows that
the case happens and that this rule is what closes it.
"""

import gzip
import json
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import MagicMock, patch

import pytest

from fivenines_agent import agent as agent_module
from fivenines_agent import icmp
from fivenines_agent import synchronizer as synchronizer_module
from fivenines_agent import uptime_checks
from fivenines_agent.agent import Agent
from fivenines_agent.icmp_result import PingResult
from fivenines_agent.node_exporters import NodeExporters
from fivenines_agent.synchronization_queue import SynchronizationQueue
from fivenines_agent.synchronizer import QueuedPayload, Synchronizer
from fivenines_agent.uptime_checks import Link, UptimeChecks

PING = {
    "id": "monitor:1",
    "version": "1",
    "protocol": "icmp",
    "host": "10.0.0.1",
    "interval": 60,
    "timeout": 1,
}
PASS = PingResult(3, [0.4] * 3, False)
FAIL = PingResult(3, [], False)


class World:
    """The server, the instance's network, and the target it pings, which
    never goes down."""

    def __init__(self, on_cut, config):
        # What becomes of a request while the network is cut: a function of
        # (the world, the results it carries, how many times it came); true to
        # answer it.
        self.on_cut = on_cut
        self.cut = threading.Event()
        # The next ping starts the cut: the payload of its tick is the first
        # one sent in it.
        self.want_cut = threading.Event()
        # The next ping of the cut lasts until the network is back.
        self.want_slow = threading.Event()
        self.slow_started = threading.Event()
        self.back = threading.Event()
        # Results the server took, by run: sent again, they are one.
        self.taken = {}
        self.tries = {}
        self.lock = threading.Lock()
        world = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_POST(self):
                size = int(self.headers["Content-Length"])
                body = self.rfile.read(size)
                results = json.loads(gzip.decompress(body)).get("uptime_checks")
                if world.take(body, results or []):
                    answer = json.dumps({"config": config}).encode()
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(answer)))
                    self.end_headers()
                    self.wfile.write(answer)
                    self.wfile.flush()
                    world.answered()
                else:
                    # Silence, until the agent hangs up.
                    self.rfile.read(1)
                    self.close_connection = True

            def log_message(self, *_args):
                pass

        family, _, _, _, address = socket.getaddrinfo(
            "localhost", 0, type=socket.SOCK_STREAM
        )[0]

        class Server(ThreadingHTTPServer):
            address_family = family
            daemon_threads = True

        self.server = Server(address[:2], Handler)
        self.port = self.server.server_address[1]

    def ping(self, _address, _timeout):
        if self.want_cut.is_set():
            self.want_cut.clear()
            with self.lock:
                self.taken.clear()
                self.cut.set()
        if not self.cut.is_set():
            return PASS
        if self.want_slow.is_set() and not self.slow_started.is_set():
            self.slow_started.set()
            assert self.back.wait(10)
            time.sleep(0.15)
        return FAIL

    def take(self, body, results):
        with self.lock:
            if self.cut.is_set():
                tries = self.tries[body] = self.tries.get(body, 0) + 1
                if not self.on_cut(self, results, tries):
                    return False
            self.taken.update({one["run"]: one["outcome"] for one in results})
            return True

    def answered(self):
        if not self.cut.is_set():
            self.back.set()

    def outcomes(self):
        with self.lock:
            return list(self.taken.values())


def the_last_try_gets_through(world, results, tries):
    """Payload N is answered on its third try, while a ping of the cut is
    still waiting for its reply."""
    if not results or tries < 3:
        return False
    world.want_slow.set()
    assert world.slow_started.wait(0.9), "no ping started during the last try"
    world.cut.clear()
    return True


def the_answer_is_lost(world, results, tries):
    """The server takes payload N at each try and its answers are lost. The
    next payload is answered."""
    if tries == 1 and len(world.tries) > 1:
        world.cut.clear()
        return True
    world.taken.update({one["run"]: one["outcome"] for one in results})
    return False


# Seconds between two payloads and between two checks, the timeout of a send
# and its tries. First case: the instance reports more often than it checks,
# so nothing newer hides the ping that ends just after the answer. Second
# case: a send is given up (the kept-alive connection's try, then its one)
# before the next payload is built, as 45 s are to 60.
CASES = [
    pytest.param(the_last_try_gets_through, (0.3, 0.5, 1, 3), id="last try"),
    pytest.param(the_answer_is_lost, (1.4, 1, 0.5, 1), id="answer lost"),
]


def until(condition, seconds=20):
    end = time.monotonic() + seconds
    while not condition():
        assert time.monotonic() < end, "timed out"
        time.sleep(0.01)


@pytest.fixture
def play(monkeypatch, tmp_path):
    """Run a whole agent through one cut and return what the server took from
    the cut on."""

    def run(on_cut, timing):
        interval, every, timeout, retry = timing
        options = {"timeout": timeout, "retry": retry, "retry_interval": 0}
        config = {
            "enabled": True,
            "interval": interval,
            "request_options": options,
            "uptime_checks": [{**PING, "interval": every}],
        }
        world = World(on_cut, config)
        threading.Thread(target=world.server.serve_forever, daemon=True).start()
        (tmp_path / "TOKEN").write_text("token\n")
        permissions = MagicMock()
        permissions.get_all.return_value = {}
        permissions.get_reasons.return_value = {}
        permissions.get.return_value = None
        monkeypatch.setenv("API_URL", f"localhost:{world.port}")
        monkeypatch.setattr(uptime_checks, "MIN_INTERVAL", 0.1)
        monkeypatch.setattr(synchronizer_module, "REQUEST_OPTIONS_FLOORS", {})
        monkeypatch.setattr(icmp, "ping", world.ping)
        for name, value in {
            "CONFIG_DIR": str(tmp_path),
            "setup_signals": lambda: None,
            "get_permissions": lambda: permissions,
            "print_capabilities_banner": lambda: None,
            "get_user_context": lambda _dir: {},
            "get_machine_id": lambda: "machine",
        }.items():
            monkeypatch.setattr(agent_module, name, value)
        monkeypatch.setattr(agent_module.shutdown, "arm_exit_deadline", lambda _c: None)
        monkeypatch.setattr(agent_module.shutdown, "exit_now", lambda _c: None)
        agent_module.exit_event.clear()
        agent = Agent()
        # The one place a whole agent is made: it reads its neighbours too.
        assert isinstance(agent.node_exporters, NodeExporters)

        def loop():
            with pytest.raises(SystemExit):
                agent.run()

        thread = threading.Thread(target=loop, daemon=True)
        thread.start()
        try:
            until(lambda: world.outcomes().count("passed") >= 1)
            world.want_cut.set()
            until(lambda: "failed" in world.outcomes())
            until(lambda: not world.cut.is_set())
            until(lambda: world.outcomes().count("passed") >= 1)
            return world.outcomes()
        finally:
            world.back.set()
            agent_module.exit_event.set()
            thread.join(10)
            agent_module.exit_event.clear()
            agent.uptime_checks.forget()
            world.server.shutdown()
            world.server.server_close()
            assert not thread.is_alive()

    return run


@pytest.mark.parametrize("case, timing", CASES)
def test_one_old_failure_at_most_arrives_after_a_cut(play, case, timing):
    outcomes = play(case, timing)
    assert outcomes.count("failed") == 1
    assert outcomes[0] == "failed" and set(outcomes[1:]) == {"passed"}


@pytest.mark.parametrize("case, timing", CASES)
def test_without_the_third_rule_two_arrive_in_a_row(play, monkeypatch, case, timing):
    monkeypatch.setattr(Link, "unanswered", lambda self: None)
    assert play(case, timing)[:2] == ["failed", "failed"]


# What the synchronizer and the queue tell the link.


class Conn:
    """An http.client connection whose getresponse does what it is told."""

    sock = None

    def __init__(self, *answers):
        self.answers = list(answers)

    def request(self, *_args):
        pass

    def getresponse(self):
        answer = self.answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        body = b'{"config": {"enabled": true}}'
        if isinstance(answer, bytes):
            answer, body = 200, answer
        response = MagicMock(status=answer, length=0, chunked=False)
        response.read.return_value = body
        response.isclosed.return_value = True
        return response

    def close(self):
        pass


@pytest.fixture
def synchronizer():
    one = Synchronizer("token", SynchronizationQueue(10), link=MagicMock(spec=Link))
    one.config["request_options"] = {"timeout": 5, "retry": 1, "retry_interval": 0}
    return one


def told(synchronizer):
    return [call[0] for call in synchronizer.link.method_calls]


@pytest.mark.parametrize(
    "answers, expected",
    [
        ([200], ["answered"]),
        # An error status is an answer: the network works.
        ([503], ["answered"]),
        ([TimeoutError()], ["unanswered"]),
        ([ConnectionResetError()], ["unanswered"]),
    ],
)
def test_the_link_hears_how_each_attempt_fared(synchronizer, answers, expected):
    with patch.object(synchronizer, "get_conn", return_value=Conn(*answers)):
        synchronizer.send_metrics({"get_config": True})
    assert told(synchronizer) == expected


@pytest.mark.parametrize(
    "error, expected",
    [
        # The server had closed it between two sends: rebuilt at once.
        (ConnectionResetError(), ["answered", "answered"]),
        (TimeoutError(), ["answered", "unanswered", "answered"]),
    ],
)
def test_a_kept_alive_connection_that_fails(synchronizer, error, expected):
    conns = [Conn(200, error), Conn(200)]
    with patch.object(synchronizer, "get_conn", side_effect=conns):
        synchronizer.send_metrics({"get_config": True})
        synchronizer.send_metrics({"get_config": True})
    assert told(synchronizer) == expected


def test_no_connection_at_all_is_a_cut(synchronizer):
    with patch.object(synchronizer, "get_conn", return_value=None):
        synchronizer.send_metrics({"get_config": True})
    assert told(synchronizer) == ["unanswered"]


def test_only_collect_counts(synchronizer):
    with patch.object(synchronizer, "get_conn", return_value=Conn(200)):
        synchronizer.send_logs({})
    with patch.object(synchronizer, "get_conn", return_value=Conn(OSError())):
        synchronizer.send_logs({})
    assert told(synchronizer) == []


@pytest.mark.parametrize(
    "answers, taken",
    [
        ([200], True),
        ([503], False),
        ([TimeoutError()], False),
        # The page of something between the agent and the server.
        ([b"<html>"], False),
        ([b"null"], False),
        ([b"[]"], False),
        ([b'{"config": null}'], False),
    ],
)
def test_a_payload_is_settled_answered_or_given_up(synchronizer, answers, taken):
    settled = MagicMock()
    with patch.object(synchronizer, "get_conn", return_value=Conn(*answers)):
        synchronizer.send_metrics(QueuedPayload(b"x", 0.0, settled))
    settled.assert_called_once_with(taken)


def test_a_payload_is_settled_when_its_send_breaks(synchronizer):
    settled = MagicMock()
    with patch.object(synchronizer, "_post", side_effect=KeyError("x")):
        with pytest.raises(KeyError):
            synchronizer.send_metrics(QueuedPayload(b"x", 0.0, settled))
    settled.assert_called_once_with(False)


def test_a_payload_the_full_queue_drops_is_settled():
    queue = SynchronizationQueue(1)
    first, second = MagicMock(), MagicMock()
    queue.put({"get_config": True})
    queue.put(QueuedPayload(b"1", 0.0, first))
    first.assert_not_called()
    # Called with the queue's lock free: it may take another.
    first.side_effect = lambda _taken: queue.qsize()
    queue.put(QueuedPayload(b"2", 0.0, second))
    # Not False: it was not sent.
    first.assert_called_once_with(None)
    second.assert_not_called()


# The rest of the agent's wiring.


def test_checks_start_before_the_collectors_and_only_results_hold_the_next(
    monkeypatch,
):
    """Three ticks nobody sends. Each collection waits for the tick's ping.
    The first tick does not serialize and the second carries no result:
    neither keeps the third from sending its own."""
    pinged = threading.Event()
    monkeypatch.setattr(icmp, "ping", lambda *_: pinged.set() or PASS)
    agent = Agent.__new__(Agent)
    agent.static_data = {}
    agent.permissions = MagicMock()
    agent.permissions.get.return_value = True
    agent.uptime_checks = uptime_checks.UptimeChecks()
    agent.apt_state_worker = agent.update_request = agent.health_records = None
    agent.queue = SynchronizationQueue(10)
    agent.synchronizer = MagicMock()
    versions = iter("112")
    agent.synchronizer.get_config.side_effect = lambda: {
        "enabled": True,
        "uptime_checks": [{**PING, "version": next(versions)}],
    }
    ticks = []

    def collect(data, _started):
        if len(ticks) != 1:
            assert pinged.wait(5), "the checks start after the collectors"
        pinged.clear()
        # A device that no longer answers SNMP changes nothing here.
        data["snmp"] = {"error": "timeout"}
        if not ticks:
            data["broken"] = object()

    def wait(_start):
        ticks.append(1)
        if len(ticks) == 3:
            agent_module.exit_event.set()

    agent_module.exit_event.clear()
    try:
        with patch.multiple(
            agent,
            _collect_metrics=collect,
            _wait_interval=wait,
            _cleanup=MagicMock(),
            _handle_sighup_refresh=MagicMock(),
            _apply_config_driven_refresh=MagicMock(),
            _handle_capture_request=MagicMock(),
            _handle_image_inventory=MagicMock(),
            _handle_apt_state=MagicMock(),
            _packages_sync_with_telemetry=MagicMock(),
            _systemd_inventory_sync_with_telemetry=MagicMock(),
        ):
            agent.run()
    finally:
        agent_module.exit_event.clear()
    sent = [
        json.loads(gzip.decompress(agent.queue.get(timeout=1).body)) for _ in range(2)
    ]
    assert [len(one["uptime_checks"]) for one in sent] == [0, 1]
    assert sent[1]["uptime_checks"][0]["version"] == "2"


def test_a_host_switched_off_forgets_its_checks():
    agent = Agent.__new__(Agent)
    agent.synchronizer = MagicMock()
    agent.synchronizer.get_config.return_value = {"enabled": None}
    agent.queue = MagicMock()
    agent.uptime_checks = MagicMock()
    agent.apt_state_worker = agent.update_request = None
    exit_event = MagicMock()
    # Stopped while it waits for the next pass.
    exit_event.is_set.side_effect = lambda: exit_event.wait.called
    with patch.object(agent, "_handle_sighup_refresh"), patch.object(
        agent, "_apply_config_driven_refresh"
    ), patch.object(agent, "_cleanup"), patch.object(
        agent_module, "exit_event", exit_event
    ):
        agent.run()
    agent.uptime_checks.forget.assert_called_once_with()


@pytest.mark.parametrize(
    "capability, entries, pending",
    [
        (False, [PING], ["icmp_ping"]),
        (True, [PING], []),
        (False, [{"protocol": "tcp"}, None], []),
        (False, {"protocol": "icmp"}, []),
        (False, None, []),
    ],
)
def test_a_ping_this_account_cannot_send_is_pending(capability, entries, pending):
    agent = Agent.__new__(Agent)
    agent.permissions = MagicMock()
    agent.permissions.get_all.return_value = {"icmp_ping": capability}
    assert agent._pending_capabilities({"uptime_checks": entries}) == pending


def test_the_dry_run_pings_loopback():
    (entry,) = agent_module._DRY_RUN_CONFIG["uptime_checks"]
    checks = UptimeChecks()
    now = time.monotonic()
    try:
        with patch.object(icmp, "ping", return_value=PASS) as ping:
            checks.begin([entry], now)
            (result,) = checks.results(now, 60, lambda: False)
    finally:
        checks.forget()
    ping.assert_called_once_with("127.0.0.1", 2)
    assert result["outcome"] == "passed"
