"""The lookup in a Prometheus: when it is done, what leaves, and that nothing
else does.

tests/fixtures/prometheus_lookup_contract.json is the server's
spec/fixtures/prometheus_lookup_contract.json, byte for byte, from
fivenines_server f444c3fbc0."""

import copy
import gc
import gzip
import json
import threading
import time
import weakref
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

import fivenines_agent.agent as agent_module
from fivenines_agent import (
    check_scheduler,
    node_exporter_read,
    prometheus_lookup,
    prometheus_read,
)
from fivenines_agent.agent import Agent
from fivenines_agent.prometheus_lookup import PrometheusLookup
from fivenines_agent.prometheus_read import Found
from tests.exporter_server import ExporterServer, certificate, ok
from tests.test_agent_update_wiring import make_agent, run_one_tick

ROOT = Path(__file__).parents[1]
CONTRACT = json.loads(
    (ROOT / "tests/fixtures/prometheus_lookup_contract.json").read_text("utf-8")
)
ENTRY = CONTRACT["config"]["prometheus_lookup"]
SCENARIOS = CONTRACT["scenarios"]


@pytest.fixture(autouse=True)
def allowed(monkeypatch):
    monkeypatch.delenv("NODE_EXPORTER_TARGETS", raising=False)


@pytest.fixture
def agent(monkeypatch):
    """One whose host names all lead to this machine."""
    monkeypatch.setattr(check_scheduler, "resolve", lambda _name: "127.0.0.1")
    one = Agent.__new__(Agent)
    one._telemetry = {}
    one.prometheus_lookup = PrometheusLookup()
    one.config = {"prometheus_lookup": copy.deepcopy(ENTRY)}
    return one


@pytest.fixture(scope="module")
def cert(tmp_path_factory):
    path = tmp_path_factory.mktemp("tls") / "server.pem"
    return path, certificate(path, ENTRY["host"])


def queue_one(agent):
    """A tick's payload, and what is called once it was sent or given up."""
    data = {}
    agent._begin_prometheus_lookup(time.monotonic())
    agent._finish_prometheus_lookup(data)
    return data, agent._carried_by(data)


def tick(agent, taken=True):
    """What a payload carries, which the server takes unless it is said."""
    data, settled = queue_one(agent)
    assert (settled is None) == (data == {})
    if data:
        settled(taken)
    return data


def new_config(agent, **changes):
    """The server answered: its config is another object, the same or not."""
    agent.config = copy.deepcopy(agent.config)
    agent.config["prometheus_lookup"].update(changes)


def settle(agent):
    end = time.monotonic() + 15
    lane = agent.prometheus_lookup._scheduler
    while any(slot.busy() for slot in list(lane._slots.values())):
        assert time.monotonic() < end
        time.sleep(0.002)


def look_once(agent):
    """The round that begins the lookup, which ended before its payload."""
    agent._begin_prometheus_lookup(time.monotonic())
    settle(agent)


def answer(agent):
    """What leaves once the lookup ended, in the only payload that has it."""
    first = tick(agent)
    settle(agent)
    sent = {**first, **tick(agent)}
    assert tick(agent) == {}
    return json.loads(json.dumps(sent["prometheus_lookup"]))


def answers_of(name):
    """The answers of a scenario, as bytes by path."""
    scenario = SCENARIOS[name]
    said = {}
    if "answers_like" in scenario:
        said.update(SCENARIOS[scenario["answers_like"]]["answers"])
    said.update(scenario["answers"])
    answers = {}
    for path, one in said.items():
        body = one["body"]
        if not isinstance(body, str):
            body = "" if body is None else json.dumps(body)
        answers[path] = ok(body.encode(), status=one["status"])
    return answers


# --- The contract ------------------------------------------------------------


def alike(sent, name):
    expected = copy.deepcopy(SCENARIOS[name]["payload"])
    if "prometheus_lookup" in expected:
        expected = expected["prometheus_lookup"]
    for one in (sent, expected):
        assert isinstance(one.pop("duration_ms"), int)
    assert sent == expected


@pytest.mark.parametrize("name", [n for n, s in SCENARIOS.items() if "answers" in s])
def test_the_contract_is_replayed(agent, cert, monkeypatch, name):
    monkeypatch.setattr(node_exporter_read.certifi, "where", lambda: str(cert[0]))
    with ExporterServer(answers_of(name), cert[0]) as server:
        agent.config["prometheus_lookup"]["port"] = server.port
        alike(answer(agent), name)
        for request in server.requests:
            assert "authorization: Basic Zml2ZW5pbmVzOnBhc3N3b3Jk\r\n" in request


def test_the_contract_when_nothing_answers(agent, cert, monkeypatch):
    with ExporterServer(b"", cert[0]) as server:
        agent.config["prometheus_lookup"]["port"] = server.port
        # A certificate nobody knows, and nobody signed.
        sent = answer(agent)
        assert server.requests == []
    assert sent["presented_fingerprint"] == node_exporter_read._sha256(cert[1]).hex()
    alike({**sent, "presented_fingerprint": "ab" * 32}, "certificate")
    agent.config["prometheus_lookup"]["version"] = "2"
    alike({**answer(agent), "version": ENTRY["version"]}, "refused")
    agent.config["prometheus_lookup"]["version"] = "3"
    monkeypatch.setenv("NODE_EXPORTER_TARGETS", "off")
    refused = answer(agent)
    assert refused["duration_ms"] == 0
    alike({**refused, "version": ENTRY["version"]}, "switched_off")


# --- Once, and never waited for ------------------------------------------------


GOOD = Found(
    "prometheus", "3", "query", dict(active=0, found=0, unanswered=0), [], [], False
)


@pytest.fixture
def looks(monkeypatch):
    """Lookups that touch no network: what each does, and who was asked."""
    done = {"asked": [], "look": lambda: GOOD}

    def look(_reader, target, address, deadline):
        done["asked"].append((target.host, address))
        done["left"] = deadline - time.monotonic()
        return done["look"]()

    monkeypatch.setattr(prometheus_lookup, "look", look)
    return done


def test_it_is_done_once_per_version(agent, looks):
    assert answer(agent)["outcome"] == "looked"
    for _ in range(3):
        assert tick(agent) == {}
    # The key comes and goes, with the lookup that was answered.
    del agent.config["prometheus_lookup"]
    assert tick(agent) == {}
    agent.config["prometheus_lookup"] = copy.deepcopy(ENTRY)
    assert tick(agent) == {}
    settle(agent)
    assert tick(agent) == {}
    assert looks["asked"] == [(ENTRY["host"], "127.0.0.1")]
    agent.config["prometheus_lookup"]["version"] = "2"
    assert answer(agent)["version"] == "2"
    assert len(looks["asked"]) == 2


def test_no_tick_waits_for_it(agent, looks):
    held = threading.Event()
    looks["look"] = lambda: held.wait(20) and GOOD
    started = time.monotonic()
    assert tick(agent) == tick(agent) == {}
    assert time.monotonic() - started < 5
    held.set()
    settle(agent)
    assert tick(agent)["prometheus_lookup"]["outcome"] == "looked"


def test_its_threads_never_hold_the_exit(agent, looks):
    seen = []
    looks["look"] = lambda: seen.append(threading.current_thread().daemon) or GOOD
    answer(agent)
    assert seen == [True]


def test_a_lookup_given_up_does_not_hold_back_the_next(agent, looks):
    held = threading.Event()
    looks["look"] = lambda: held.wait(20) and GOOD
    assert tick(agent) == {}
    end = time.monotonic() + 5
    while not looks["asked"]:
        assert time.monotonic() < end
        time.sleep(0.002)
    looks["look"] = lambda: GOOD
    agent.config["prometheus_lookup"]["version"] = "2"
    assert answer(agent)["version"] == "2"
    held.set()


def test_its_time_counts_from_the_round_that_begins_it(agent, looks, monkeypatch):
    def resolve(_name):
        time.sleep(0.3)
        return "127.0.0.1"

    monkeypatch.setattr(check_scheduler, "resolve", resolve)
    agent.config["prometheus_lookup"]["timeout"] = 9
    tick(agent)
    # What a later round says of it does not start it again.
    new_config(agent)
    look_once(agent)
    # 0.3 s less, a step of Windows' clock (16 ms) allowed for.
    assert 8 < looks["left"] < 8.75
    new_config(agent, version="2")
    assert answer(agent)["version"] == "2"
    assert 8 < looks["left"] < 8.75


def test_a_name_that_takes_all_its_time(agent, monkeypatch):
    def resolve(_name):
        time.sleep(1.1)
        return "127.0.0.1"

    monkeypatch.setattr(check_scheduler, "resolve", resolve)
    with ExporterServer(b"") as server:
        agent.config["prometheus_lookup"].update(
            scheme="http", port=server.port, basic_auth=None, timeout=1
        )
        sent = answer(agent)
        assert server.requests == []
    assert (sent["outcome"], sent["error"]) == ("failed", "timeout")


def test_a_lookup_that_waits_for_a_thread_ends_in_its_time(agent, looks, monkeypatch):
    held = threading.Event()
    monkeypatch.setattr(check_scheduler, "resolve", lambda _name: held.wait(20) and "")
    agent.config["prometheus_lookup"]["timeout"] = 1
    for version in "123":
        new_config(agent, version=version)
        assert tick(agent) == {}
    time.sleep(1)
    assert tick(agent) == {}
    time.sleep(1.1)
    sent = tick(agent)["prometheus_lookup"]
    lasted = sent.pop("duration_ms")
    assert 2000 < lasted < 9000
    assert sent == {
        "id": ENTRY["id"],
        "version": "3",
        "outcome": "failed",
        "error": "timeout",
    }
    new_config(agent)
    assert tick(agent) == {}
    held.set()
    assert looks["asked"] == []


def test_an_entry_that_cannot_be_used_has_no_time(agent, looks):
    answer(agent)
    new_config(agent, version="2")
    held = threading.Event()
    looks["look"] = lambda: held.wait(20) and GOOD
    agent.config["prometheus_lookup"]["timeout"] = 1
    tick(agent)
    agent.config = {"prometheus_lookup": "x"}
    assert tick(agent) == {}
    agent.prometheus_lookup._began -= 99
    assert tick(agent) == {}
    assert agent._telemetry["prometheus_lookup"].keys() == {"duration_ms"}
    held.set()


def test_what_ends_after_its_time_was_said_changes_nothing(agent, looks):
    looks["look"] = lambda: held.wait(20) and GOOD
    held = threading.Event()
    agent.config["prometheus_lookup"]["timeout"] = 1
    tick(agent)
    agent.prometheus_lookup._began -= 3
    data = {}
    agent._finish_prometheus_lookup(data)
    assert data["prometheus_lookup"]["error"] == "timeout"
    held.set()
    settle(agent)
    again = {}
    agent._finish_prometheus_lookup(again)
    assert again == data


def test_what_ended_for_another_config_never_leaves(agent, looks):
    look_once(agent)
    # It changed within the tick.
    agent.prometheus_lookup._held = ("other", "1")
    data = {}
    agent._finish_prometheus_lookup(data)
    assert data == {}


def test_a_host_switched_off_forgets_it(agent, looks):
    looks["look"] = lambda: time.sleep(0.05) or GOOD
    agent._begin_prometheus_lookup(time.monotonic())
    agent.prometheus_lookup.forget()
    settle(agent)
    assert agent.prometheus_lookup._scheduler.finished(0) == []
    # It was not answered: asked again, it is done again.
    assert answer(agent)["outcome"] == "looked"


def test_without_a_lookup_nothing_is_said(agent):
    agent.config = {}
    assert tick(agent) == {}
    assert agent._telemetry == {}
    agent.prometheus_lookup = None
    assert tick(agent) == {}


def one_round(answers):
    """The steps of a whole round of the loop, and the payload it queues."""
    agent = make_agent({"enabled": True, "interval": 90, "prometheus_lookup": ENTRY})
    steps = MagicMock()
    steps.lookup.begin.return_value = None
    steps.lookup.answer.return_value = answers
    agent.prometheus_lookup = steps.lookup
    with patch.multiple(
        agent,
        _collect_metrics=steps.collect,
        _systemd_inventory_sync_with_telemetry=steps.inventory,
        _finish_node_exporters=steps.exporters,
    ), patch.object(agent_module, "dry_run", return_value=False), patch.object(
        agent_module, "updater_status", return_value=None
    ):
        run_one_tick(agent)
    started = steps.collect.call_args.args[1]
    steps.lookup.begin.assert_called_once_with(ENTRY, started)
    queued = json.loads(gzip.decompress(agent.queue.put.call_args_list[0].args[0].body))
    return [name for name, _args, _kwargs in steps.mock_calls], queued


def test_a_round_begins_it_first_and_takes_its_answer_last():
    order = ["lookup.begin", "collect", "inventory", "exporters", "lookup.answer"]
    steps, queued = one_round({"id": "a"})
    assert steps == [*order, "lookup.carry"]
    assert queued["prometheus_lookup"] == {"id": "a"}
    steps, queued = one_round(None)
    assert steps == order
    assert "prometheus_lookup" not in queued


def test_the_loop_forgets_it_on_a_host_switched_off():
    agent = make_agent({"enabled": False, "prometheus_lookup": ENTRY})
    agent.prometheus_lookup = MagicMock()
    run_one_tick(agent)
    agent.prometheus_lookup.forget.assert_called_once_with()
    agent.prometheus_lookup.begin.assert_not_called()


# --- Until a payload that carries it is taken -------------------------------------


def test_an_answer_that_is_lost_leaves_again(agent, looks):
    look_once(agent)
    first = tick(agent, taken=False)
    # Nothing came from the server since: it could not take it either.
    assert tick(agent) == tick(agent) == {}
    new_config(agent)
    assert tick(agent) == first != {}
    new_config(agent)
    assert tick(agent) == {}
    assert len(looks["asked"]) == 1


def test_one_payload_at_a_time_carries_it(agent, looks):
    look_once(agent)
    first, settled = queue_one(agent)
    assert first["prometheus_lookup"]["outcome"] == "looked"
    # The config of an earlier payload: it says nothing of this one.
    new_config(agent)
    assert queue_one(agent) == ({}, None)
    settled(False)
    assert queue_one(agent) == ({}, None)
    new_config(agent)
    assert tick(agent) == first


def test_the_config_of_an_earlier_payload_brings_nothing_back(agent, looks):
    look_once(agent)
    first, settled = queue_one(agent)
    # The payload before it is taken, then this one is not, between two rounds.
    new_config(agent)
    settled(False)
    assert tick(agent) == tick(agent) == {}
    new_config(agent)
    assert tick(agent) == first != {}


def test_no_config_is_kept_once_it_is_withdrawn(agent, looks):
    """It holds the sign-in."""

    class Entry(dict):
        pass

    agent.config["prometheus_lookup"] = Entry(ENTRY)
    kept = weakref.ref(agent.config["prometheus_lookup"])
    look_once(agent)
    assert tick(agent, taken=False) != {}
    assert tick(agent) == {}
    agent.config = {}
    agent.prometheus_lookup.forget()
    gc.collect()
    assert kept() is None


def test_three_payloads_carry_it_at_most(agent, looks):
    look_once(agent)
    carried = []
    for _ in range(12):
        new_config(agent)
        carried.append(tick(agent, taken=False) != {})
        # The round after a refused payload leaves without it.
        carried.append(tick(agent, taken=False) != {})
    assert carried == [True, False] * 3 + [False] * 18


def test_a_payload_the_full_queue_drops_is_not_one_of_the_three(agent, looks):
    look_once(agent)
    for taken in [None] * 5 + [False] * 3:
        new_config(agent)
        assert tick(agent, taken) != {}
        new_config(agent)
        assert tick(agent) == {}
    new_config(agent)
    assert tick(agent) == {}


def test_a_lost_answer_does_not_leave_for_another_lookup(agent, looks):
    look_once(agent)
    _, settled = queue_one(agent)
    new_config(agent, version="2")
    settled(False)
    held = threading.Event()
    looks["look"] = lambda: held.wait(20) and GOOD
    assert tick(agent) == {}
    new_config(agent)
    assert tick(agent) == {}
    held.set()
    settle(agent)
    assert tick(agent)["prometheus_lookup"]["version"] == "2"


def test_what_becomes_of_an_old_answer_changes_nothing_of_the_new(agent, looks):
    look_once(agent)
    _, first = queue_one(agent)
    new_config(agent, version="2")
    look_once(agent)
    second, settled = queue_one(agent)
    assert second["prometheus_lookup"]["version"] == "2"
    first(True)
    settled(False)
    assert tick(agent) == {}
    new_config(agent)
    assert tick(agent) == second


def test_a_payload_that_was_never_queued_did_not_carry_it(agent, looks):
    look_once(agent)
    data = {}
    agent._finish_prometheus_lookup(data)
    # Another reading could not be written as JSON: this round is dropped.
    assert tick(agent) == data != {}


def test_a_payload_tells_everybody_it_carries_something_of():
    one = Agent.__new__(Agent)
    one.uptime_checks = MagicMock()
    one.prometheus_lookup = MagicMock()
    assert one._carried_by({"uptime_checks": [], "cpu": 1}) is None
    one._carried_by({"uptime_checks": [1], "prometheus_lookup": {"id": "a"}})(True)
    one.uptime_checks.link.carry.return_value.assert_called_once_with(True)
    one.prometheus_lookup.carry.return_value.assert_called_once_with(True)
    one._carried_by({"uptime_checks": [1]})(False)
    one.uptime_checks.link.carry.return_value.assert_called_with(False)
    one.prometheus_lookup.carry.assert_called_once_with()


# --- What is not looked at ---------------------------------------------------------


@pytest.mark.parametrize(
    "entry", ["x", [], {}, {"id": "a"}, {"id": 1, "version": "1"}, {"id": "a" * 65}]
)
def test_an_entry_without_an_id_is_not_answered(agent, looks, capsys, entry):
    agent.config["prometheus_lookup"] = entry
    assert tick(agent) == tick(agent) == {}
    assert capsys.readouterr().out.count("no usable id or version") == 1
    assert looks["asked"] == []


@pytest.mark.parametrize(
    "changes",
    [
        {"scheme": "http"},
        {"verify_ssl": False},
        {"scheme": "ftp"},
        {"host": "169.254.169.254"},
        {"host": "a b"},
        {"port": 0},
        {"path": "prom"},
        {"path": "/prom?x"},
        {"path": "/prom#x"},
        {"timeout": 0},
        {"fingerprint": "ab"},
    ],
)
def test_an_entry_that_cannot_be_asked(agent, looks, changes):
    agent.config["prometheus_lookup"].update(changes)
    sent = answer(agent)
    assert (sent["outcome"], sent["error"]) == ("not_looked", "invalid_target")
    assert looks["asked"] == []


def test_a_name_that_leads_to_a_refused_address(agent, looks, monkeypatch):
    monkeypatch.setattr(check_scheduler, "resolve", lambda _name: "169.254.169.254")
    sent = answer(agent)
    assert (sent["outcome"], sent["error"]) == ("not_looked", "invalid_target")
    assert looks["asked"] == []


def test_a_name_that_does_not_resolve(agent, looks, monkeypatch):
    def resolve(_name):
        raise check_scheduler.socket.gaierror(check_scheduler.socket.EAI_NONAME, "no")

    monkeypatch.setattr(check_scheduler, "resolve", resolve)
    sent = answer(agent)
    assert (sent["outcome"], sent["error"]) == ("failed", "dns_failed")


def test_a_name_that_does_not_resolve_in_time(agent, looks, monkeypatch):
    def resolve(_name):
        time.sleep(1.1)
        raise check_scheduler.socket.gaierror(check_scheduler.socket.EAI_NONAME, "no")

    monkeypatch.setattr(check_scheduler, "resolve", resolve)
    agent.config["prometheus_lookup"]["timeout"] = 1
    sent = answer(agent)
    assert (sent["outcome"], sent["error"]) == ("failed", "timeout")


@pytest.mark.parametrize("after, error", [(4.9, "dns_failed"), (5.1, "timeout")])
def test_the_time_of_a_name_counts_from_the_round_that_begins(looks, after, error):
    """The wait for a thread is in it."""
    one = PrometheusLookup()
    entry = {**CONTRACT["config"]["prometheus_lookup"], "timeout": 5}
    one.begin(entry, time.monotonic())
    ended = one._began + after
    said = SimpleNamespace(
        check=SimpleNamespace(id=entry["id"], version=entry["version"]),
        result=None,
        error="dns_failed",
        started=ended - 0.1,
        ended=ended,
    )
    with patch.object(one._scheduler, "finished", return_value=[said]):
        sent = one.answer()
    assert (sent["outcome"], sent["error"]) == ("failed", error)


def test_a_trouble_of_ours(agent, looks):
    def broken():
        raise MemoryError

    looks["look"] = broken
    sent = answer(agent)
    assert (sent["outcome"], sent["error"]) == ("not_looked", "agent_error")


# --- The two limits ----------------------------------------------------------------


def addresses(count, prefix="h"):
    return [("http", f"{prefix}{n}", 9100, "/metrics") for n in range(count)]


def cut(jobs, unanswered=(), truncated=False):
    counts = {"active": 9, "found": 8, "unanswered": 7}
    found = Found("prometheus", "3", "query", counts, jobs, unanswered, truncated)
    block = prometheus_lookup._cut(found)
    assert block["counts"] == counts
    sizes = [(job["name"], len(job["addresses"])) for job in block["jobs"]]
    return sizes, len(block["unanswered"]), block["truncated"]


def test_five_thousand_addresses_at_most():
    jobs = [("a", addresses(3000)), ("b", addresses(1999))]
    assert cut(jobs, addresses(1)) == ([("a", 3000), ("b", 1999)], 1, False)
    assert cut(jobs, addresses(2)) == ([("a", 3000), ("b", 1999)], 1, True)
    more = [("a", addresses(3000)), ("b", addresses(2001)), ("c", addresses(1))]
    assert cut(more, addresses(1)) == ([("a", 3000), ("b", 2000)], 0, True)
    full = [("a", addresses(5000)), ("b", addresses(1))]
    assert cut(full) == ([("a", 5000)], 0, True)
    assert cut([], truncated=True) == ([], 0, True)


def test_nine_hundred_thousand_bytes_at_most(agent, looks):
    long = [("https", "h" * 200, n, "/" + "m" * 300) for n in range(1, 4001)]
    names = [("\u00e9" * 200, long[:500]), ("\U0001f600" * 200, long)]
    counts = {"active": 1, "found": 1, "unanswered": 1}
    looks["look"] = lambda: Found("p", "3", "query", counts, names, long, False)
    # The longest an id can weigh in JSON.
    changes = {"id": "\U0001f600" * 64, "version": "\U0001f601" * 64}
    agent.config["prometheus_lookup"].update(changes)
    sent = answer(agent)
    assert 895_000 < len(json.dumps(sent)) <= 900_000
    assert [len(job["addresses"]) for job in sent["jobs"]][0] == 500
    assert (sent["unanswered"], sent["truncated"]) == ([], True)


def test_a_name_that_does_not_fit_ends_the_list(monkeypatch):
    monkeypatch.setattr(prometheus_lookup, "MAX_BLOCK_BYTES", 2_200)
    jobs = [("a", addresses(1)), ("b" * 2000, addresses(1)), ("c", addresses(1))]
    assert cut(jobs, addresses(1)) == ([("a", 1)], 0, True)
    assert cut(jobs[:2]) == ([("a", 1)], 0, True)


# --- Nothing else leaves --------------------------------------------------------------


PLANTED = "planted"
SIGN_IN = f"user:{PLANTED}@"


def secret_targets():
    """Targets that hold PLANTED wherever a person can write it."""
    for n, (url, job) in enumerate(
        [
            (f"http://{SIGN_IN}a:9100/metrics", "a"),
            (f"http://b:9100/metrics?token={PLANTED}#{PLANTED}", "b"),
            (f"http://user:{PLANTED}%40c:9100/metrics", "c"),
            (f"http://user:1/{SIGN_IN}d:9100/metrics", "d"),
            (f"http://user:1?{SIGN_IN}d:9100/metrics", "d"),
            (f"http://user:1#{PLANTED}%40d:9100/metrics", "d"),
            ("http://e:9100/metrics", f"http://{SIGN_IN}e"),
            ("http://f:9100/metrics", f"{SIGN_IN}f"),
            (f"http://g:9100/{PLANTED}/federate", "g"),
            (f"http://{PLANTED}:9200/metrics", "not one"),
        ]
    ):
        for health in ("up", "down"):
            yield {
                "discoveredLabels": {"__param_password": PLANTED},
                "labels": {"instance": f"{n}{health}", "job": job, "x": PLANTED},
                "scrapePool": f"x@{PLANTED}",
                "scrapeUrl": url,
                "lastError": f"Get {url}: {PLANTED}",
                "health": health,
            }


@pytest.mark.parametrize("tells", [True, False])
def test_what_is_planted_leaves_nowhere(agent, monkeypatch, capsys, tells):
    monkeypatch.setenv("LOG_LEVEL", "debug")
    targets = list(secret_targets())
    listed = {"status": "success", "data": {"activeTargets": targets}}
    result = [
        {"metric": one["labels"]}
        for one in targets
        if "not one" != one["labels"]["job"]
    ]
    series = {"status": "success", "data": {"result": result}}
    answers = {"/api/v1/targets": ok(json.dumps(listed).encode())}
    if tells:
        answers["/api/v1/query"] = ok(json.dumps(series).encode())
    with ExporterServer(answers) as server:
        agent.config["prometheus_lookup"].update(
            scheme="http", port=server.port, basic_auth=None
        )
        sent = answer(agent)
    assert sent["outcome"] == "looked"
    assert sent["counts"]["active"] == 20
    assert sent["counts"]["found"] == 4
    everything = json.dumps([sent, agent._telemetry]) + "".join(capsys.readouterr())
    assert "prometheus_lookup: looked, 20 active, 4 found" in everything
    assert PLANTED not in everything


def test_a_failure_says_nothing_of_whom_was_asked(agent, monkeypatch, capsys):
    monkeypatch.setenv("LOG_LEVEL", "debug")

    def broken(*_args):
        raise ValueError(PLANTED)

    monkeypatch.setattr(prometheus_read, "send", broken)
    with ExporterServer(b"") as server:
        agent.config["prometheus_lookup"].update(
            host=f"{PLANTED}.lan", scheme="http", port=server.port, basic_auth=None
        )
        assert answer(agent)["error"] == "agent_error"
    agent.config["prometheus_lookup"]["version"] = "2"
    monkeypatch.setattr(agent.prometheus_lookup, "_check", broken)
    assert tick(agent) == {}
    everything = json.dumps(agent._telemetry) + "".join(capsys.readouterr())
    assert "ValueError" in everything
    assert PLANTED not in everything


@pytest.mark.parametrize("outcome", ["looked", "failed"])
def test_the_payload_shown_in_the_log_has_no_address(monkeypatch, capsys, outcome):
    monkeypatch.setenv("LOG_LEVEL", "debug")
    block = {"id": "a", "outcome": outcome}
    if outcome == "looked":
        found = [["http", PLANTED, 9100, "/metrics"]]
        block["counts"] = {"active": 77}
        block["jobs"] = [{"name": PLANTED, "addresses": found}]
        block["unanswered"] = found
    data = {"cpu": 12, "prometheus_lookup": block}
    before = copy.deepcopy(data)
    Agent._show_payload(data)
    shown = capsys.readouterr().out
    assert PLANTED not in shown
    assert f'"outcome": "{outcome}"' in shown and '"cpu": 12' in shown
    assert ('"active": 77' in shown) == (outcome == "looked")
    # What leaves is whole.
    assert data == before
