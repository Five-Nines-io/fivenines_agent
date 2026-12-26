"""The ping and TCP checks the server assigns (#494).

tests/fixtures/uptime_checks_contract_payload.json is the server's
spec/fixtures/uptime_checks_contract_payload.json, byte for byte (sha256
04f57279067549f205ab548a7c813f652f9acd8badfbb6e31d9458c6373a519d). It is written
there first: change it there, then copy it here.

Every `config` of the fixture and every hostile entry goes through the agent's
own tick (_begin_uptime_checks, _finish_uptime_checks), its scheduler and its
threads; only the network is replaced. The two cases of a cut run on a whole
agent in test_uptime_checks_agent.py.
"""

import json
import socket
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from fivenines_agent import agent as agent_module
from fivenines_agent import (
    check_scheduler,
    icmp,
    icmp_result,
    subprocess_utils,
    tcp_check,
    uptime_checks,
)
from fivenines_agent.agent import Agent
from fivenines_agent.check_scheduler import Check, Finished
from fivenines_agent.icmp_result import PingResult, PingUnavailable
from fivenines_agent.tcp_check import ConnectResult
from fivenines_agent.uptime_checks import Link, UptimeChecks

ROOT = Path(__file__).resolve().parents[1]
CONTRACT = json.loads(
    (ROOT / "tests/fixtures/uptime_checks_contract_payload.json").read_text(
        encoding="utf-8"
    )
)
SCENARIOS = {scenario["name"]: scenario for scenario in CONTRACT["scenarios"]}
CODES = CONTRACT["error_codes"]


class Network:
    """What the checks meet instead of the network. `pings` and `connects`
    hold, per address, what answers: a value, an exception, or a function."""

    def __init__(self):
        self.names = {}
        self.pings = {}
        self.connects = {}
        self.touched = []

    def _answer(self, kind, answers, key):
        self.touched.append((kind, key))
        answer = answers[key]
        if callable(answer):
            answer = answer()
        if isinstance(answer, Exception):
            raise answer
        return answer

    def resolve(self, name):
        return self._answer("lookup", self.names, name)

    def ping(self, address, timeout):
        assert 1 <= timeout <= 5
        return self._answer("ping", self.pings, address)

    def connect(self, address, port, timeout):
        assert 1 <= timeout <= 5
        return self._answer("connect", self.connects, address)


@pytest.fixture
def network(monkeypatch):
    fake = Network()
    monkeypatch.setattr(check_scheduler, "resolve", fake.resolve)
    monkeypatch.setattr(icmp, "ping", fake.ping)
    monkeypatch.setattr(tcp_check, "tcp_connect", fake.connect)
    return fake


@pytest.fixture
def agent(network):
    one = Agent.__new__(Agent)
    one.uptime_checks = UptimeChecks()
    one.permissions = {"icmp_ping": True}
    one._telemetry = {}
    yield one
    one.uptime_checks.forget()


def whole_seconds():
    """time.monotonic() without its fraction. A minute added to it is then a
    minute exactly: next to a power of two (512 s after the machine started,
    1024 s...), `now + 60 - now` can read 59.99999999999994, and a check with
    an interval of 60 is not due yet."""
    return float(int(time.monotonic()))


def tick(agent, config, started=None):
    """One tick of the collection loop, for its uptime checks alone."""
    started = time.monotonic() if started is None else started
    agent.config = config
    data = {}
    agent._begin_uptime_checks(data, started)
    agent._finish_uptime_checks(data, started)
    return data


def valid(result):
    """Whether the server takes the result (the fixture's payload contract)."""
    if not isinstance(result, dict):
        return False
    outcome, error = result.get("outcome"), result.get("error")
    if (
        not all(
            isinstance(result.get(key), str) and 0 < len(result[key]) <= 64
            for key in ("id", "version", "run")
        )
        or type(result.get("offset_ms")) is not int
    ):
        return False
    if outcome == "passed":
        rtt = result.get("rtt_ms")
        return error is None and isinstance(rtt, (int, float)) and rtt >= 0
    return error in CODES.get(outcome, ()) and "rtt_ms" not in result


def stub(network, entry, result):
    """Make the network answer `entry` with what `result` says it found."""
    address = result["address"] or entry["host"]
    error = result["error"]
    if error == "invalid_target":
        network.names[entry["host"]] = "0.0.0.0"
    elif error == "dns_failed":
        network.names[entry["host"]] = socket.gaierror(socket.EAI_NONAME, "unknown")
    elif error == "agent_error":
        network.pings[address] = ValueError("broken")
    elif entry["protocol"] == "icmp":
        network.pings[address] = PingResult(
            result.get("sent", 0),
            [result.get("rtt_ms")] * result.get("received", 0),
            error == "unreachable",
        )
    else:
        network.connects[address] = ConnectResult(result.get("rtt_ms"), error)


def same(got, expected):
    """Equal but for the run and the time, which are each run's own."""
    assert len({one["run"] for one in got}) == len(got)
    assert all(valid(one) for one in got)

    def told(results):
        return [{**one, "run": None, "offset_ms": None} for one in results]

    by_id = {one["id"]: one for one in told(got)}
    assert len(by_id) == len(got)
    assert by_id == {one["id"]: one for one in told(expected)}


# Those whose payload is one tick's answer to the config.
PLAIN = [
    "icmp_passed",
    "icmp_partial_loss",
    "icmp_no_reply",
    "icmp_unreachable",
    "icmp_ipv6",
    "tcp_passed",
    "tcp_refused",
    "tcp_timeout",
    "name_does_not_resolve",
    "ping_unavailable",
    "invalid_target",
    "agent_error",
    "payload_sent_twice",
    "paused_meanwhile",
    "zero_round_trip",
    "superseded_version",
    "device_polled_over_snmp",
]
# Those a test below plays on its own.
STAGED = [
    "over_budget",
    "finished_after_the_last_payload",
    "two_results_for_one_check",
    "nothing_finished",
    "collector_failed",
    "older_agent",
    "no_check_left",
    "unknown_or_reassigned",
]


def test_every_scenario_is_replayed():
    assert sorted(PLAIN + STAGED) == sorted(SCENARIOS)


@pytest.mark.parametrize("name", PLAIN)
def test_contract_scenario(agent, network, name):
    config, payload = SCENARIOS[name]["config"], SCENARIOS[name]["payload"]
    results = {one["id"]: one for one in payload["uptime_checks"]}
    for entry in config["uptime_checks"]:
        if results[entry["id"]]["error"] == "ping_unavailable":
            agent.permissions = {"icmp_ping": False}
        else:
            stub(network, entry, results[entry["id"]])
    data = tick(agent, config)
    same(data["uptime_checks"], payload["uptime_checks"])
    # The keys and their order too: what the server reads is the document's.
    for one in data["uptime_checks"]:
        assert list(one) == list(results[one["id"]])
        assert 0 <= one["offset_ms"] < 5000


def test_contract_examples(agent, network):
    config = CONTRACT["config_example"]
    payload = CONTRACT["payload_example"]["uptime_checks"]
    for entry, result in zip(config["uptime_checks"], payload):
        stub(network, entry, result)
    same(tick(agent, config)["uptime_checks"], payload)


def test_contract_limits():
    assert CONTRACT["limits"] == {
        "packets": icmp_result.PACKETS,
        "max_entries": uptime_checks.MAX_ENTRIES,
        "max_concurrent": check_scheduler.RUN_THREADS,
        "harvest_deadline_s": uptime_checks.HARVEST_DEADLINE,
        "max_concurrent_lookups": check_scheduler.LOOKUP_THREADS,
        "resolve_timeout_s": check_scheduler.RESOLVE_TIMEOUT,
        "id_max_chars": uptime_checks.MAX_OPAQUE_CHARS,
        "version_max_chars": uptime_checks.MAX_OPAQUE_CHARS,
        "run_max_chars": 64,
    }


def test_the_replay_refuses_what_the_server_drops():
    """`valid`, which every replayed result passed, is the server's rule."""
    assert not any(valid(one) for one in CONTRACT["hostile_payload"]["dropped"])


class Gate:
    """A target that answers when told to."""

    def __init__(self, answer):
        self.answer = answer
        self.open = threading.Event()

    def __call__(self):
        assert self.open.wait(10)
        return self.answer


def idle(agent, until=5):
    """Wait for the running checks, without taking their results."""
    scheduler = agent.uptime_checks._scheduler
    end = time.monotonic() + until
    with scheduler._changed:
        while scheduler._any_busy():
            assert scheduler._changed.wait(end - time.monotonic())


def test_contract_over_budget(agent, network):
    scenario = SCENARIOS["over_budget"]
    gate = network.pings["172.30.10.40"] = Gate(PingResult(3, [], False))
    now = time.monotonic()
    try:
        assert tick(agent, scenario["config"], now - 60) == {"uptime_checks": []}
        # A payload later the turn is due again. Read at once, not after the
        # ten seconds the tick would give the first one.
        agent.config = scenario["config"]
        data = {}
        agent._begin_uptime_checks(data, now)
        data["uptime_checks"] = agent.uptime_checks.results(now, 60, lambda: True)
        same(data["uptime_checks"], scenario["payload"]["uptime_checks"])
        assert data["uptime_checks"][0]["offset_ms"] == 0
    finally:
        gate.open.set()


def test_contract_finished_after_the_last_payload(agent, network):
    scenario = SCENARIOS["finished_after_the_last_payload"]
    config = {**scenario["config"], "interval": 10}
    gate = network.pings["172.30.10.40"] = Gate(PingResult(3, [], False))
    now = time.monotonic()
    assert tick(agent, config, now - 5) == {"uptime_checks": []}
    gate.open.set()
    idle(agent)
    ended = time.monotonic()
    (result,) = tick(agent, config, now + 51.5)["uptime_checks"]
    same([result], scenario["payload"]["uptime_checks"])
    assert -51500 <= result["offset_ms"] <= -51500 + (ended - now) * 1000 + 1


def test_contract_two_results_for_one_check(agent, network):
    """The fixture's payload is against the contract: the agent sends the
    newest alone."""
    scenario = SCENARIOS["two_results_for_one_check"]
    gate = network.pings["172.30.10.40"] = Gate(PingResult(3, [], False))
    now = time.monotonic()
    assert tick(agent, scenario["config"], now - 60) == {"uptime_checks": []}
    gate.open.set()
    idle(agent)
    (result,) = tick(agent, scenario["config"], now)["uptime_checks"]
    same([result], scenario["payload"]["uptime_checks"][:1])
    assert result["offset_ms"] >= 0
    assert [kind for kind, _ in network.touched] == ["ping", "ping"]


def test_contract_nothing_finished(agent, network):
    scenario = SCENARIOS["nothing_finished"]
    network.pings["172.30.10.40"] = PingResult(3, [0.4] * 3, False)
    now = time.monotonic()
    assert len(tick(agent, scenario["config"], now)["uptime_checks"]) == 1
    # An agent that reports every 10 s, a check every 5 minutes.
    assert tick(agent, scenario["config"], now + 10) == scenario["payload"]
    assert len(network.touched) == 1


@pytest.mark.parametrize("half", ["begin", "results"])
def test_contract_collector_failed(agent, monkeypatch, half, network):
    scenario = SCENARIOS["collector_failed"]
    network.pings["172.30.10.40"] = PingResult(3, [0.4] * 3, False)

    def broken(*_):
        raise KeyError("x")

    monkeypatch.setattr(agent.uptime_checks, half, broken)
    assert tick(agent, scenario["config"]) == scenario["payload"]
    name = "uptime_checks_begin" if half == "begin" else "uptime_checks"
    assert "x" in json.dumps(agent._telemetry[name], default=str)


def test_contract_no_check_and_no_key(agent, network):
    network.pings["172.30.10.40"] = PingResult(3, [0.4] * 3, False)
    config = SCENARIOS["icmp_passed"]["config"]
    now = time.monotonic()
    for name in ("no_check_left", "older_agent"):
        assert len(tick(agent, config, now)["uptime_checks"]) == 1
        assert tick(agent, SCENARIOS[name]["config"], now) == SCENARIOS[name]["payload"]
        # A check that comes back runs at once, whatever its interval says.
    assert len(tick(agent, config, now)["uptime_checks"]) == 1
    # Anything but a list is no list.
    assert tick(agent, {"uptime_checks": {"id": "x"}}, now) == {}


def test_contract_unknown_or_reassigned(agent, network):
    """The agent sends results for the ids its config holds, no other."""
    scenario = SCENARIOS["unknown_or_reassigned"]
    (entry,) = scenario["config"]["uptime_checks"]
    unknown, known = scenario["payload"]["uptime_checks"]
    stub(network, entry, known)
    network.pings[unknown["address"]] = gate = Gate(PingResult(3, [0.3] * 3, False))
    gone = {**entry, "id": unknown["id"], "host": unknown["address"]}
    now = time.monotonic()
    agent.config = {"uptime_checks": [entry, gone]}
    agent._begin_uptime_checks({}, now - 60)
    gate.open.set()
    idle(agent)
    same(tick(agent, scenario["config"], now)["uptime_checks"], [known])


def test_an_edited_check_drops_the_old_versions_result(agent, network):
    (entry,) = SCENARIOS["superseded_version"]["config"]["uptime_checks"]
    network.pings["172.30.10.40"] = PingResult(3, [], False)
    now = time.monotonic()
    agent.config = {"uptime_checks": [entry]}
    agent._begin_uptime_checks({}, now)
    idle(agent)
    edited = {**entry, "version": "2"}
    (result,) = tick(agent, {"uptime_checks": [edited]}, now + 1)["uptime_checks"]
    assert result["version"] == "2"


def test_contract_over_limit(agent, network):
    (entry,) = SCENARIOS["icmp_passed"]["config"]["uptime_checks"]
    network.pings["172.30.10.40"] = PingResult(3, [0.4] * 3, False)
    expected = CONTRACT["over_limit"]["result"]
    entries = [{**entry, "id": f"monitor:{n}"} for n in range(300)]
    entries.append({**entry, "id": expected["id"]})
    results = tick(agent, {"uptime_checks": entries})["uptime_checks"]
    assert len(results) == 301 and len(network.touched) == 300
    by_id = {one["id"]: one for one in results}
    refused = by_id.pop(expected["id"])
    assert refused["offset_ms"] == 0
    same([refused], [expected])
    assert {one["outcome"] for one in by_id.values()} == {"passed"}


@pytest.mark.parametrize("why", ["over_limit", "ping_unavailable"])
def test_a_check_refused_while_it_runs_says_nothing_else(agent, network, why):
    """Same id and version: its place in the list, or the account, changed."""
    (entry,) = SCENARIOS["icmp_passed"]["config"]["uptime_checks"]
    gate = network.pings["172.30.10.40"] = Gate(PingResult(3, [0.4], False))
    config = {"uptime_checks": [entry], "interval": 10}
    now = time.monotonic()
    assert tick(agent, config, now - 5) == {"uptime_checks": []}
    if why == "ping_unavailable":
        agent.permissions = {"icmp_ping": False}
    else:
        others = [{"id": f"m{n}", "version": "1"} for n in range(300)]
        config["uptime_checks"] = others + [entry]
    told = tick(agent, config, now)["uptime_checks"]
    gate.open.set()
    told += tick(agent, config, now + 5)["uptime_checks"]
    assert entry["id"] not in [one["id"] for one in told]
    told = tick(agent, config, now + 60)["uptime_checks"]
    assert [one["error"] for one in told if one["id"] == entry["id"]] == [why]


@pytest.fixture
def nothing_leaves(monkeypatch, network):
    """No packet, no process, no lookup: the real modules, whose ways out
    are cut."""

    def out(*args, **_kwargs):
        raise AssertionError(f"went out: {args}")

    monkeypatch.setattr(socket, "socket", out)
    monkeypatch.setattr(socket, "getaddrinfo", out)
    monkeypatch.setattr(subprocess_utils.subprocess, "Popen", out)
    return network


@pytest.mark.parametrize(
    "entry",
    CONTRACT["hostile_config"]["invalid_target"],
    ids=lambda entry: f"{entry['protocol']} {entry['host']!r}",
)
def test_contract_invalid_target(agent, nothing_leaves, capsys, entry):
    (result,) = tick(agent, {"uptime_checks": [entry]})["uptime_checks"]
    assert valid(result)
    assert (result["id"], result["version"]) == (entry["id"], entry["version"])
    assert (result["outcome"], result["error"]) == ("not_checked", "invalid_target")
    assert result["address"] is None
    assert nothing_leaves.touched == []
    # Counted in the log, never quoted.
    said = capsys.readouterr().out
    assert "1 refused" in said
    assert entry["id"] not in said
    assert not entry["host"] or entry["host"] not in said


@pytest.mark.parametrize("entry", CONTRACT["hostile_config"]["dropped"], ids=repr)
def test_contract_dropped(agent, nothing_leaves, capsys, entry):
    assert tick(agent, {"uptime_checks": [entry]}) == {"uptime_checks": []}
    assert nothing_leaves.touched == []
    said = capsys.readouterr().out
    assert "1 dropped" in said and "monitor" not in said


def test_hostile_entries_leave_the_others_alone(agent, network):
    (entry,) = SCENARIOS["icmp_passed"]["config"]["uptime_checks"]
    network.pings["172.30.10.40"] = PingResult(3, [0.4] * 3, False)
    hostile = CONTRACT["hostile_config"]
    entries = hostile["dropped"] + hostile["invalid_target"] + [entry, dict(entry)]
    results = tick(agent, {"uptime_checks": entries})["uptime_checks"]
    # The hostile ones share one id: the first is answered, the rest dropped,
    # as is the good one sent twice.
    assert [one["outcome"] for one in results] == ["not_checked", "passed"]


@pytest.mark.parametrize(
    "more",
    [
        {"interval": True},
        {"interval": float("nan")},
        {"interval": 10**400},
        {"interval": "60"},
        {"interval": 59},
        {"timeout": None},
        {"timeout": 5.1},
        {"timeout": 0.5},
        {"timeout": True},
        {"protocol": None},
        {"protocol": ["icmp"]},
        {"protocol": "tcp"},
        {"protocol": "tcp", "port": 80.0},
        {"protocol": "tcp", "port": True},
        {"protocol": "tcp", "port": 65536},
        {"host": "fe80::1%eth0"},
        {"host": ["10.0.0.1"]},
    ],
    ids=repr,
)
def test_more_entries_that_are_refused(agent, nothing_leaves, more):
    (entry,) = SCENARIOS["icmp_passed"]["config"]["uptime_checks"]
    (result,) = tick(agent, {"uptime_checks": [{**entry, **more}]})["uptime_checks"]
    assert result["error"] == "invalid_target"
    assert nothing_leaves.touched == []


def test_problems_are_logged_once_per_change(agent, network, capsys):
    bad = CONTRACT["hostile_config"]["invalid_target"][0]
    now = time.monotonic()
    tick(agent, {"uptime_checks": [bad]}, now)
    tick(agent, {"uptime_checks": [bad]}, now + 60)
    assert capsys.readouterr().out.count("1 refused") == 1
    tick(agent, {"uptime_checks": [bad] + [None] * 1200}, now + 120)
    assert "of 1201 entries, 1200 dropped" in capsys.readouterr().out


@pytest.mark.parametrize("protocol", ["icmp", "tcp"])
def test_a_name_checked_at_the_address_it_resolves_to(agent, network, protocol):
    (entry,) = SCENARIOS["icmp_passed"]["config"]["uptime_checks"]
    entry = {**entry, "host": "nas.lan", "protocol": protocol, "port": 80}
    network.names["nas.lan"] = "10.1.2.3"
    network.pings["10.1.2.3"] = PingResult(3, [1.0, 2.0, 4.5], False)
    network.connects["10.1.2.3"] = ConnectResult(2.5)
    now = whole_seconds()
    (result,) = tick(agent, {"uptime_checks": [entry]}, now)["uptime_checks"]
    assert (result["address"], result["rtt_ms"]) == ("10.1.2.3", 2.5)
    # Resolved again at each turn, and judged again.
    network.names["nas.lan"] = "224.0.0.1"
    (result,) = tick(agent, {"uptime_checks": [entry]}, now + 60)["uptime_checks"]
    assert (result["outcome"], result["error"]) == ("not_checked", "invalid_target")
    assert len(network.touched) == 3


def test_a_ping_this_account_cannot_send_after_all(agent, network):
    """The capability said it could, or said nothing."""
    config = SCENARIOS["icmp_passed"]["config"]
    network.pings["172.30.10.40"] = PingUnavailable("no")
    agent.permissions = {}
    (result,) = tick(agent, config)["uptime_checks"]
    assert (result["outcome"], result["error"]) == ("not_checked", "ping_unavailable")


def test_no_packet_left_and_unreachable(agent, network):
    network.pings["172.30.10.40"] = PingResult(0, [], True)
    (result,) = tick(agent, SCENARIOS["icmp_passed"]["config"])["uptime_checks"]
    assert (result["outcome"], result["error"]) == ("failed", "unreachable")
    assert "sent" not in result and "received" not in result


def test_a_vote_is_kept_before_a_newer_not_checked(agent, network):
    """Ended at +57 s, the ping must not be lost to the not_checked of its
    next turn, which says less."""
    config = SCENARIOS["icmp_passed"]["config"]
    network.pings["172.30.10.40"] = PingResult(3, [], False)
    now = whole_seconds()
    agent.config = config
    agent._begin_uptime_checks({}, now - 60)
    idle(agent)
    agent.permissions = {"icmp_ping": False}
    (result,) = tick(agent, config, now)["uptime_checks"]
    assert result["outcome"] == "failed"
    # Alone, the not_checked goes.
    (result,) = tick(agent, config, now + 60)["uptime_checks"]
    assert result["error"] == "ping_unavailable"


(ENTRY,) = SCENARIOS["icmp_passed"]["config"]["uptime_checks"]


def test_a_tick_waits_for_its_checks_and_nothing_else(agent, network):
    config = {"interval": 60, "uptime_checks": [{**ENTRY, "host": "10.0.0.1"}]}
    start = time.monotonic()
    network.pings["10.0.0.1"] = PingResult(3, [0.4], False)
    assert len(tick(agent, config, start)["uptime_checks"]) == 1
    # Nothing is due, nothing runs.
    assert tick(agent, config, start + 1)["uptime_checks"] == []
    assert time.monotonic() - start < 4


def test_a_slow_check_holds_neither_a_short_interval_nor_a_stop(agent, network):
    gate = network.pings["10.0.0.1"] = Gate(PingResult(3, [0.4], False))
    config = {"interval": 1, "uptime_checks": [{**ENTRY, "host": "10.0.0.1"}]}
    start = time.monotonic()
    assert tick(agent, config, start)["uptime_checks"] == []
    assert 0.4 < time.monotonic() - start < 4
    stop = threading.Timer(0.1, agent_module.exit_event.set)
    stop.start()
    start = time.monotonic()
    try:
        assert tick(agent, {**config, "interval": 60}, start)["uptime_checks"] == []
        assert time.monotonic() - start < 4
    finally:
        stop.join()
        agent_module.exit_event.clear()
        gate.open.set()


def test_the_tick_waits_ten_seconds_or_half_its_interval():
    seen = []
    checks = UptimeChecks()
    checks._scheduler = SimpleNamespace(
        finished=lambda until, _: seen.append(until) or []
    )
    checks.results(100, 60, None)
    checks.results(100, 5, None)
    assert seen == [110, 102.5]


# Link: the three rules.


def ended(started):
    return Finished(Check("a", "1", 60), "run", started, started + 1)


@pytest.fixture
def link(monkeypatch):
    clock = SimpleNamespace(now=100.0)
    monkeypatch.setattr(
        uptime_checks, "time", SimpleNamespace(monotonic=lambda: clock.now)
    )
    one = Link()
    one.clock = clock
    return one


def test_link_lets_everything_through_while_sends_are_answered(link):
    link.answered()
    assert link.allowed([ended(1)]) == [ended(1)]


def test_link_after_a_cut_only_what_started_after_the_answer(link):
    link.unanswered()
    assert link.allowed([ended(99), ended(101)]) == []
    link.answered()
    link.clock.now = 200.0
    # The first answer after the cut counts, not the later ones.
    link.answered()
    assert link.allowed([ended(99), ended(100), ended(101)]) == [ended(101)]
    link.unanswered()
    assert link.allowed([ended(201)]) == []
    link.answered()
    assert link.allowed([ended(101), ended(201)]) == [ended(201)]


def test_link_one_payload_of_results_at_a_time(link):
    settled = link.carry()
    assert link.allowed([ended(1)]) == []
    settled(False)
    assert link.allowed([ended(1)]) == [ended(1)]
