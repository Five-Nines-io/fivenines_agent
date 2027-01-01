"""The questions asked of a customer's Prometheus: when they are asked, what
leaves, and that nothing else does.

tests/fixtures/prometheus_questions_contract.json is shared with the server,
byte for byte."""

import copy
import gzip
import json
import math
import threading
import time
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

import fivenines_agent.agent as agent_module
from fivenines_agent import (
    check_scheduler,
    node_exporter_read,
    prometheus_ask,
    prometheus_questions,
)
from fivenines_agent.agent import Agent
from fivenines_agent.prometheus_questions import PrometheusQuestions
from tests.exporter_server import certificate, ok
from tests.test_agent_update_wiring import make_agent, run_one_tick
from tests.test_prometheus_ask import ExporterServer
from tests.test_uptime_checks import whole_seconds

ROOT = Path(__file__).parents[1]
CONTRACT = json.loads(
    (ROOT / "tests/fixtures/prometheus_questions_contract.json").read_text("utf-8")
)
LIVE, ONCE = CONTRACT["config"]["prometheus_questions"]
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
    one.prometheus_questions = PrometheusQuestions()
    one.queue = MagicMock()
    one.queue.weight.return_value = 0
    one.config = {"interval": 60, "prometheus_questions": [copy.deepcopy(LIVE)]}
    return one


@pytest.fixture(scope="module")
def cert(tmp_path_factory):
    path = tmp_path_factory.mktemp("tls") / "server.pem"
    return path, certificate(path, LIVE["host"])


def configure(agent, *entries):
    """The server answered: its config is another object."""
    agent.config = {
        **agent.config,
        "prometheus_questions": copy.deepcopy(list(entries)),
    }


def settle(agent):
    end = time.monotonic() + 15
    for lane in (agent.prometheus_questions._live, agent.prometheus_questions._once):
        while any(slot.busy() for slot in list(lane._slots.values())):
            assert time.monotonic() < end
            time.sleep(0.002)


def tick(agent, at=None, taken=True):
    """The entries a payload carries, once every round begun has ended."""
    started = time.monotonic() if at is None else at
    data = {}
    agent._begin_prometheus_questions(data, started)
    settle(agent)
    agent._finish_prometheus_questions(data, started)
    settled = agent._carried_by(data)
    assert (settled is None) == (not data.get("prometheus_answers"))
    if settled is not None:
        settled(taken)
    return data.get("prometheus_answers")


# --- The contract -----------------------------------------------------------------


def answers_of(scenario):
    answers = {}
    for path, one in scenario["answers"].items():
        body = one["body"]
        body = body if isinstance(body, str) else json.dumps(body)
        answers[path] = ok(body.encode(), status=one["status"])
    return answers


def entry_of(scenario):
    entry = copy.deepcopy({"live": LIVE, "once": ONCE}[scenario["entry"]])
    if "questions" in scenario:
        entry["questions"] = copy.deepcopy(scenario["questions"])
    return entry


def alike(sent, expected):
    """The same, whatever the time it took."""
    sent, expected = copy.deepcopy(sent), copy.deepcopy(expected)
    for one in (sent, expected):
        assert isinstance(one.pop("duration_ms"), int)
        assert isinstance(one.pop("offset_ms"), int)
        one.get("answers", []).sort(key=lambda answer: answer["id"])
    for ours, theirs in zip(
        sent.get("answers", []), expected.get("answers", []), strict=True
    ):
        age, told = ours.pop("age_ms", None), theirs.pop("age_ms", None)
        assert (age is None) == (told is None)
        if age is not None:
            # A whole second here is that of the past's last slot.
            assert 0 <= age - told // 1000 * 1000 < 5000
    assert json.loads(json.dumps(sent)) == expected


@pytest.mark.parametrize("name", [n for n, s in SCENARIOS.items() if "answers" in s])
def test_the_contract_is_replayed(agent, cert, monkeypatch, name):
    monkeypatch.setattr(node_exporter_read.certifi, "where", lambda: str(cert[0]))
    scenario = SCENARIOS[name]
    with ExporterServer(answers_of(scenario), cert[0]) as server:
        configure(agent, {**entry_of(scenario), "port": server.port})
        (sent,) = tick(agent)
        alike(sent, scenario["payload"])
        assert server.requests
        for request in server.requests:
            assert request.startswith("GET /api/v1/")
            assert "authorization: Basic Zml2ZW5pbmVzOnBhc3N3b3Jk\r\n" in request


def test_the_contract_when_nothing_answers(agent, cert, monkeypatch):
    with ExporterServer(b"", cert[0]) as server:
        configure(agent, {**LIVE, "port": server.port})
        # A certificate nobody knows, and nobody signed.
        (sent,) = tick(agent)
        assert server.requests == []
    assert sent["presented_fingerprint"] == node_exporter_read._sha256(cert[1]).hex()
    sent["presented_fingerprint"] = "ab" * 32
    alike(sent, SCENARIOS["certificate"]["payload"])
    configure(agent, {**LIVE, "port": server.port, "version": "2"})
    (sent,) = tick(agent)
    alike({**sent, "version": LIVE["version"]}, SCENARIOS["refused"]["payload"])
    monkeypatch.setenv("NODE_EXPORTER_TARGETS", "off")
    configure(agent, LIVE)
    (sent,) = tick(agent)
    assert sent["duration_ms"] == 0
    alike(sent, SCENARIOS["switched_off"]["payload"])


def test_the_contract_names_every_word():
    """What a scenario says is in the contract's lists."""
    contract = CONTRACT["payload_contract"]
    for scenario in SCENARIOS.values():
        for one, where in [(scenario["payload"], "error")] + [
            (answer, "answers[].error")
            for answer in scenario["payload"].get("answers", [])
        ]:
            if "error" in one:
                assert one["error"] in contract[f"{where} ({one['outcome']})"]


# --- When ----------------------------------------------------------------------------


@pytest.fixture
def asks(monkeypatch):
    """Rounds that touch no network: what each does, and what was asked."""
    done = {"asked": [], "answer": lambda one: {"outcome": "answered", "rows": []}}

    def ask(_reader, target, address, questions, seconds):
        done["asked"].append([one.id for one in questions])
        done["seconds"] = seconds
        done["thread"] = threading.current_thread()
        assert (target.host, address) == (LIVE["host"], "127.0.0.1")
        answers = [{"id": one.id, **done["answer"](one)} for one in questions]
        return {"outcome": "asked", "answers": answers}

    monkeypatch.setattr(prometheus_questions, "ask", ask)
    return done


def test_a_live_entry_is_asked_at_each_interval(agent, asks):
    begun = whole_seconds()
    assert len(tick(agent, begun)) == 1
    assert tick(agent, begun + 5) == []
    assert tick(agent, begun + 59) == []
    assert len(tick(agent, begun + 60)) == 1
    assert len(asks["asked"]) == 2
    # Its round ends before the next one is due.
    assert asks["seconds"] == 48
    # Another version is another entry.
    configure(agent, {**LIVE, "version": "2", "interval": 600})
    (sent,) = tick(agent, begun + 61)
    assert sent["version"] == "2"
    assert asks["seconds"] == 50
    assert asks["thread"].daemon


def test_an_entry_asked_once(agent, asks):
    configure(agent, LIVE, ONCE)
    begun = whole_seconds()
    assert [one["id"] for one in tick(agent, begun)] == [ONCE["id"], LIVE["id"]]
    configure(agent, LIVE, ONCE)
    assert [one["id"] for one in tick(agent, begun + 60)] == [LIVE["id"]]
    configure(agent, LIVE, {**ONCE, "version": "2"})
    assert [one["version"] for one in tick(agent, begun + 61)] == ["2"]
    assert asks["seconds"] == 50


def test_an_answer_somebody_waits_for_leaves_again_when_it_is_lost(agent, asks):
    configure(agent, ONCE)
    (first,) = tick(agent, taken=False)
    # Nothing came from the server since.
    assert tick(agent) == []
    configure(agent, ONCE)
    (again,) = tick(agent)
    assert {**again, "offset_ms": 0} == {**first, "offset_ms": 0}
    # Its moment is the same: further from this tick.
    assert again["offset_ms"] <= first["offset_ms"]
    configure(agent, ONCE)
    assert tick(agent) == []
    assert len(asks["asked"]) == 1


def test_a_live_round_that_is_lost_is_a_gap(agent, asks):
    begun = whole_seconds()
    assert len(tick(agent, begun, taken=False)) == 1
    for later in (1, 2, 3):
        configure(agent, LIVE)
        assert tick(agent, begun + later) == []


def test_a_payload_waits_for_fast_rounds_alone(agent, asks, monkeypatch):
    questions = agent.prometheus_questions
    waits = []
    whole = questions._live.finished

    def finished(until, stopped):
        waits.append(until)
        return whole(until, stopped)

    begun = whole_seconds()
    tick(agent, begun)
    monkeypatch.setattr(questions._live, "finished", finished)
    tick(agent, begun + 60)
    assert waits == [0, begun + 70]
    # As long as one of them is slow, none is waited for.
    for slow in (2.5, math.inf):
        questions._lasted[LIVE["id"]] = slow
        waits.clear()
        tick(agent, begun + 61)
        assert waits == [0, begun + 61]
    # The tick that comes fast, while somebody waits, waits less.
    questions._lasted.clear()
    agent.config["interval"] = 5
    waits.clear()
    tick(agent, begun + 62)
    assert waits == [0, begun + 64.5]


def test_a_round_still_under_way_at_its_next_turn(agent, asks):
    held = threading.Event()
    asks["answer"] = lambda one: held.wait(20) and {"outcome": "answered"}
    begun = whole_seconds()
    data = {}
    agent._begin_prometheus_questions(data, begun)
    while not asks["asked"]:
        time.sleep(0.002)
    agent._begin_prometheus_questions(data, begun + 60)
    agent.prometheus_questions._lasted[LIVE["id"]] = math.inf
    agent._finish_prometheus_questions(data, begun)
    (sent,) = data["prometheus_answers"]
    assert (sent["outcome"], sent["error"]) == ("not_asked", "over_budget")
    # Not a fast one: nothing waits for it.
    assert agent.prometheus_questions._lasted[LIVE["id"]] == math.inf
    held.set()
    settle(agent)


def test_the_questions_without_time_are_first_at_the_next_round(agent, asks):
    first, second, third = (one["id"] for one in LIVE["questions"])
    late = {"outcome": "not_asked", "error": "no_time"}
    fine = {"outcome": "answered"}
    asks["answer"] = lambda one: late if one.id in (second, third) else fine
    begun = whole_seconds()
    tick(agent, begun)
    asks["answer"] = lambda one: fine
    tick(agent, begun + 60)
    tick(agent, begun + 120)
    assert asks["asked"] == [
        [first, second, third],
        [second, third, first],
        [first, second, third],
    ]


def test_a_name_that_does_not_resolve(agent, asks, monkeypatch):
    def nobody(_name):
        raise OSError(111, "planted")

    monkeypatch.setattr(check_scheduler, "resolve", nobody)
    monkeypatch.setattr(check_scheduler, "_name_failed", lambda _e: True)
    (sent,) = tick(agent)
    assert (sent["outcome"], sent["error"]) == ("failed", "dns_failed")
    assert asks["asked"] == []


def test_what_breaks_here_is_not_said_of_the_prometheus(agent, asks):
    def broken(_one):
        raise MemoryError

    asks["answer"] = broken
    (sent,) = tick(agent)
    assert (sent["outcome"], sent["error"]) == ("not_asked", "agent_error")


# --- The config --------------------------------------------------------------------------


@pytest.mark.parametrize(
    "changes, error",
    [
        ({"interval": 29}, "invalid_target"),
        ({"interval": 3601}, "invalid_target"),
        ({"interval": None}, "invalid_target"),
        ({"host": "169.254.169.254"}, "invalid_target"),
        ({"path": "/a?b=c"}, "invalid_target"),
        ({"path": "/a#b"}, "invalid_target"),
        ({"scheme": "http"}, "invalid_target"),
        ({"questions": None}, "invalid_question"),
        ({"questions": []}, "invalid_question"),
        ({"questions": [{"id": "a", "kind": "other"}, "b", {}]}, "invalid_question"),
    ],
)
def test_an_entry_that_cannot_be_asked(agent, asks, changes, error):
    configure(agent, {**LIVE, **changes})
    (sent,) = tick(agent)
    assert (sent["outcome"], sent["error"]) == ("not_asked", error)
    assert asks["asked"] == []


def test_entries_that_are_dropped_are_counted_once(agent, asks, capsys):
    broken = [None, {**LIVE, "id": 5}, {**LIVE, "version": ""}, LIVE, LIVE]
    configure(agent, *broken)
    assert len(tick(agent)) == 1
    tick(agent)
    said = capsys.readouterr().out
    assert said.count("of 5 entries, 4 dropped") == 1
    configure(agent, LIVE)
    tick(agent)
    assert "of 1 entries" not in capsys.readouterr().out


def test_no_more_entries_than_the_limits(agent, asks, capsys):
    entries = [{**LIVE, "id": f"l{n}"} for n in range(22)]
    entries += [{**ONCE, "id": f"o{n}"} for n in range(12)]
    configure(agent, *entries)
    sent = tick(agent)
    refused = {one["id"] for one in sent if one.get("error") == "over_limit"}
    assert refused == {"l20", "l21", "o10", "o11"}
    assert len(sent) == 34
    assert "4 over_limit" in capsys.readouterr().out


def test_no_more_questions_than_the_limit(agent, asks):
    asked = {"kind": "value", "query": "up", "most": 1}
    questions = [{**asked, "id": f"q{n}"} for n in range(300)]
    questions[5:5] = [{**asked, "id": "q0"}, {**asked, "id": ""}]
    configure(agent, {**LIVE, "questions": questions})
    (sent,) = tick(agent)
    assert asks["asked"] == [[f"q{n}" for n in range(100)]]
    words = {one["id"]: one.get("error") for one in sent["answers"]}
    assert len(words) == 200 == len(sent["answers"])
    assert {name for name, word in words.items() if word == "over_limit"} == {
        f"q{n}" for n in range(100, 200)
    }


def test_nothing_is_kept_of_an_entry_that_is_gone(agent, asks):
    configure(agent, LIVE, ONCE)
    questions = agent.prometheus_questions
    agent.queue.weight.return_value = 1 << 30
    assert tick(agent) == []
    assert questions._waiting and questions._answers
    configure(agent, {**LIVE, "id": "other"})
    agent.queue.weight.return_value = 0
    assert [one["id"] for one in tick(agent)] == ["other"]
    agent.config = {}
    assert tick(agent) is None
    for kept in (questions._waiting, questions._answers, questions._lasted):
        assert kept == {}
    assert questions._next == questions._said == {}


def test_a_round_of_an_entry_that_changed_never_leaves(agent, asks):
    data = {}
    agent._begin_prometheus_questions(data, time.monotonic())
    settle(agent)
    configure(agent, {**LIVE, "version": "2"})
    assert [one["version"] for one in tick(agent)] == ["2"]


def test_what_ended_for_another_version_never_leaves(agent, asks):
    data = {}
    agent._begin_prometheus_questions(data, time.monotonic())
    settle(agent)
    # It changed within the tick.
    agent.prometheus_questions._held[False] = {LIVE["id"]: "2"}
    agent._finish_prometheus_questions(data, time.monotonic())
    assert data["prometheus_answers"] == []


# --- What a payload may hold ----------------------------------------------------------------


def test_what_does_not_fit_in_a_payload_leaves_in_the_next(agent, asks, monkeypatch):
    monkeypatch.setattr(prometheus_questions, "MAX_BLOCK_BYTES", 10_000)
    asks["answer"] = lambda one: {"outcome": "answered", "rows": ["x" * 700]}
    entries = [{**LIVE, "id": name} for name in "abc"]
    begun = whole_seconds()
    configure(agent, *entries)
    sent = [one["id"] for one in tick(agent, begun)]
    assert len(sent) == 2
    (left,) = set("abc") - set(sent)
    # It is first at the next payload, with its last round alone.
    assert tick(agent, begun + 60)[0]["id"] == left
    assert len(asks["asked"]) == 6


def test_nothing_is_added_to_a_queue_that_is_too_heavy(agent, asks):
    configure(agent, LIVE, ONCE)
    agent.queue.weight.return_value = (64 << 20) + 1
    begun = whole_seconds()
    assert tick(agent, begun) == []
    assert tick(agent, begun + 60) == []
    agent.queue.weight.return_value = 0
    assert {one["id"] for one in tick(agent, begun + 61)} == {LIVE["id"], ONCE["id"]}
    assert tick(agent, begun + 62) == []


def test_what_waits_is_bounded(agent, asks, monkeypatch):
    """The one that waits since the longest is the gap."""
    monkeypatch.setattr(prometheus_questions, "MAX_WAITING_BYTES", 10_000)
    asks["answer"] = lambda one: {"outcome": "answered", "rows": ["x" * 700]}
    agent.queue.weight.return_value = 1 << 30
    begun = whole_seconds()
    for later, held in enumerate(("a", "ab", "abc")):
        configure(agent, *({**LIVE, "id": name} for name in held))
        assert tick(agent, begun + later) == []
    assert list(agent.prometheus_questions._waiting) == ["b", "c"]


def test_the_loop_weighs_nothing(agent, asks, monkeypatch):
    """Megabytes, at each tick, for as long as a round waits."""
    threads = []

    def weight(found):
        threads.append(threading.current_thread())
        return prometheus_ask.weight(found)

    monkeypatch.setattr(prometheus_questions, "weight", weight)
    configure(agent, LIVE, ONCE)
    agent.queue.weight.return_value = 1 << 30
    begun = whole_seconds()
    assert tick(agent, begun) == tick(agent, begun + 1) == []
    agent.queue.weight.return_value = 0
    assert len(tick(agent, begun + 2)) == 2
    assert len(threads) == 2
    assert threading.current_thread() not in threads


def test_a_round_weighs_no_less_than_what_leaves(agent, asks, monkeypatch):
    asks["answer"] = lambda one: {"outcome": "answered", "rows": [["\U0001f600", 1]]}
    name = "\U0001f600" * 64
    configure(agent, {**LIVE, "id": name, "version": name})
    agent.queue.weight.return_value = 1 << 30
    tick(agent)
    weighs = agent.prometheus_questions._waiting[name].weighs
    agent.queue.weight.return_value = 0
    assert len(json.dumps(tick(agent))) <= weighs


# --- In the agent's loop ------------------------------------------------------------------------


def one_round(answers):
    """The steps of a whole round of the loop, and the payload it queues."""
    agent = make_agent({"enabled": True, "interval": 90, "prometheus_questions": [1]})
    agent.queue.weight.return_value = 7
    steps = MagicMock()
    steps.asks.begin.return_value = None
    steps.asks.results.return_value = answers
    agent.prometheus_questions = steps.asks
    with patch.multiple(
        agent,
        _collect_metrics=steps.collect,
        _finish_node_exporters=steps.exporters,
    ), patch.object(agent_module, "dry_run", return_value=False), patch.object(
        agent_module, "updater_status", return_value=None
    ):
        run_one_tick(agent)
    started = steps.collect.call_args.args[1]
    steps.asks.begin.assert_called_once_with([1], started)
    steps.asks.results.assert_called_once_with(
        started, 90, agent_module.exit_event.is_set, 7
    )
    queued = json.loads(gzip.decompress(agent.queue.put.call_args_list[0].args[0].body))
    return [name for name, _args, _kwargs in steps.mock_calls], queued


def test_a_round_begins_them_first_and_takes_their_answers_last():
    order = ["asks.begin", "collect", "exporters", "asks.results"]
    steps, queued = one_round([{"id": "a"}])
    assert steps[:5] == [*order, "asks.carry"]
    assert queued["prometheus_answers"] == [{"id": "a"}]
    steps, queued = one_round([])
    assert steps == order
    assert queued["prometheus_answers"] == []


def test_the_loop_forgets_them_on_a_host_switched_off():
    agent = make_agent({"enabled": False, "prometheus_questions": [LIVE]})
    agent.prometheus_questions = MagicMock()
    run_one_tick(agent)
    agent.prometheus_questions.forget.assert_called_once_with()
    agent.prometheus_questions.begin.assert_not_called()


def test_without_a_prometheus_nothing_is_said(agent):
    for config in ({}, {"prometheus_questions": []}, {"prometheus_questions": "a"}):
        agent.config = config
        assert tick(agent) is None
    agent.prometheus_questions = None
    agent.config = {"prometheus_questions": [LIVE]}
    data = {}
    agent._begin_prometheus_questions(data, 0)
    agent._finish_prometheus_questions(data, 0)
    assert data == agent._telemetry == {}


# --- Nothing else leaves ----------------------------------------------------------------------------


PLANTED = "planted"


def test_what_is_planted_is_in_no_log(agent, monkeypatch, capsys):
    monkeypatch.setenv("LOG_LEVEL", "debug")
    series = {"metric": {"zone": PLANTED, "job": "a"}, "value": [1, "5"]}
    body = {"status": "success", "data": {"result": [series]}}
    refused = {"error": "https://user:planted@example.test", "status": "error"}
    answers = {
        **{
            path: ok(json.dumps(one["body"]).encode())
            for path, one in SCENARIOS["answered"]["answers"].items()
            if "time()" in path
        },
        "/api/v1/query?query=good": ok(json.dumps(body).encode()),
        "/api/v1/query": ok(json.dumps(refused).encode(), status=422),
    }
    asked = {"kind": "value", "most": 5, "labels": ["job"]}
    questions = [
        {**asked, "id": "good", "query": "good"},
        {**asked, "id": "bad", "query": PLANTED},
    ]
    with ExporterServer(answers) as server:
        configure(
            agent,
            {
                **LIVE,
                "scheme": "http",
                "basic_auth": None,
                "port": server.port,
                "host": f"{PLANTED}.lan",
                "questions": questions,
            },
        )
        sent = tick(agent)
    good, bad = sent[0]["answers"]
    assert (good["rows"], bad["error"]) == ([["a", 5]], "bad_query")
    everything = json.dumps([sent, agent._telemetry]) + "".join(capsys.readouterr())
    assert f"prometheus_questions: {LIVE['id']}: asked" in everything
    assert PLANTED not in everything


def test_a_failure_says_nothing_of_whom_was_asked(agent, monkeypatch, capsys):
    monkeypatch.setenv("LOG_LEVEL", "debug")

    def broken(*_args):
        raise ValueError(PLANTED)

    monkeypatch.setattr(prometheus_ask, "send", broken)
    with ExporterServer(b"") as server:
        changes = {"scheme": "http", "basic_auth": None, "port": server.port}
        configure(agent, {**LIVE, **changes, "host": f"{PLANTED}.lan"})
        (sent,) = tick(agent)
    assert sent["error"] == "agent_error"
    monkeypatch.setattr(agent.prometheus_questions, "_check", broken)
    # Null in the payload: the round of this tick did not work.
    assert tick(agent) is None
    everything = json.dumps(agent._telemetry) + "".join(capsys.readouterr())
    assert "ValueError" in everything
    assert PLANTED not in everything


def test_a_change_is_said_once(agent, asks, capsys):
    begun = whole_seconds()
    for later in (0, 60):
        tick(agent, begun + later)
    assert capsys.readouterr().out.count(f"{LIVE['id']}: asked") == 1


def test_the_payload_shown_in_the_log_has_no_answer(monkeypatch, capsys):
    monkeypatch.setenv("LOG_LEVEL", "debug")
    answers = [{"id": "a", "rows": [[PLANTED, 5]]}]
    entries = [{"id": "b", "outcome": "asked", "answers": answers}, {"id": "c"}]
    data = {"cpu": 12, "prometheus_answers": entries}
    before = copy.deepcopy(data)
    Agent._show_payload(data)
    shown = capsys.readouterr().out
    assert PLANTED not in shown
    assert '"answers": 1' in shown and '"cpu": 12' in shown
    # What leaves is whole.
    assert data == before
