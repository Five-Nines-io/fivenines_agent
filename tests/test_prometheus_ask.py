"""What each question asks of a Prometheus, and what is made of its answer.

The contract itself is replayed in test_prometheus_questions.py."""

import json
import math
import re
import threading
import time

import pytest

from fivenines_agent import node_exporter_read
from fivenines_agent import prometheus_ask as asking
from fivenines_agent.node_exporter_read import Failed, Reader, endpoint
from fivenines_agent.prometheus_ask import ask, question
from tests.exporter_server import ExporterServer as AnyServer
from tests.exporter_server import ok

NOW = 1798675512.5


class ExporterServer(AnyServer):
    """Its answers are by address, without the time each question has left."""

    def _answer_to(self, request):
        return super()._answer_to(re.sub(r"&timeout=\d+ms", "", request))


CONNECTION = {"scheme": "http", "host": "127.0.0.1", "path": "/", "timeout": 5}


def success(data):
    return ok(json.dumps({"status": "success", "data": data}).encode())


def refused(status, error, kind="bad_data"):
    said = {"status": "error", "errorType": kind, "error": error}
    return ok(json.dumps(said).encode(), status=status)


def vector(*items):
    result = [{"metric": metric, "value": [NOW, value]} for metric, value in items]
    return success({"resultType": "vector", "result": result})


def matrix(*items):
    result = [{"metric": metric, "values": values} for metric, values in items]
    return success({"resultType": "matrix", "result": result})


def value(query="up", most=100, **more):
    return {"id": "a", "kind": "value", "query": query, "most": most, **more}


def past(**more):
    return {**value(), "kind": "past", "seconds": 900, "step": 300, **more}


def at(query, more=""):
    """Where a question asks `query`."""
    return f"/api/v1/query?query={query}{more}"


def clock(asked_for=NOW, now=NOW):
    """The time a Prometheus answers for, and the one it is there."""
    said = [vector(({}, str(one))) for one in (asked_for, now)]
    return dict(zip((at("time()"), at("time()", "&nocache=1")), said))


def put(answers, *questions, seconds=10, server=None, **changes):
    """The answer to one round of `questions`, of a Prometheus with a clock."""
    with ExporterServer({**clock(), **answers}) as there:
        if server is not None:
            server.append(there)
        target = endpoint({**CONNECTION, "port": there.port, **changes}, "a/b")
        judged = [question({**one, "id": str(n)}) for n, one in enumerate(questions)]
        assert all(judged)
        return ask(Reader(), target, "127.0.0.1", judged, seconds)


def only(answers, one, **more):
    """What is said of a single question."""
    said = put(answers, one, **more)
    if said["outcome"] != "asked":
        return said
    (answer,) = said["answers"]
    assert answer.pop("id") == "0"
    return answer


# --- A question judged ----------------------------------------------------------


@pytest.mark.parametrize(
    "asked",
    [
        value(),
        value(labels=["a"] * 35, most=1000),
        value(query="x" * 4000),
        past(step=15, seconds=15 * 1500),
        past(seconds=300),
        past(seconds=300 * 300, most=1000),
        {"id": "a", "kind": "names", "most": 1},
        {"id": "a", "kind": "names", "query": "http", "most": 20000},
        {"id": "a", "kind": "metric", "query": '{"a.b"}'},
    ],
)
def test_a_question_that_can_be_asked(asked):
    assert question(asked).id == "a"


@pytest.mark.parametrize(
    "asked",
    [
        None,
        value(id=""),
        value(id="x" * 65),
        value(query=""),
        value(query=None),
        value(query="x" * 4001),
        value(query="\ud800"),
        value(most=0),
        value(most=1001),
        value(most=True),
        value(most=1.5),
        value(labels="region"),
        value(labels=["a"] * 36),
        value(labels=[""]),
        value(labels=[1]),
        value(kind=["value"]),
        value(kind="other"),
        past(step=14),
        past(step=None),
        past(seconds=299),
        past(seconds=300 * 1500 + 1),
        past(seconds=300 * 301, most=1000),
        {"id": "a", "kind": "names", "most": 20001},
        {"id": "a", "kind": "names", "query": 5, "most": 1},
        {"id": "a", "kind": "metric"},
    ],
)
def test_a_question_that_cannot(asked):
    assert question(asked) is None


# --- Numbers ----------------------------------------------------------------------


def test_what_is_no_number_is_null_never_zero():
    texts = ["0", "-0.5", "1e3", "NaN", "+Inf", "-Inf", "1e300", "12345678901234567890"]
    items = [({"n": str(n)}, text) for n, text in enumerate(texts)]
    said = only({"/api/v1/query": vector(*items)}, value())
    assert [row[1] for row in said["rows"]] == [
        *(0, -0.5, 1000, None, None, None, 1e300),
        1.2345678901234567e19,
    ]


def test_the_labels_asked_for_are_the_only_ones_that_leave():
    series = {"__name__": "up", "job": "a", "secret": "planted"}
    said = only({"/api/v1/query": vector((series, "1"))}, value(labels=["job", "zone"]))
    assert (said["labels"], said["rows"]) == (["job", "zone"], [["a", "", 1]])
    assert "planted" not in json.dumps(said)


def test_two_series_the_labels_do_not_tell_apart_are_never_merged():
    # The name alone tells them apart.
    items = [({"__name__": name, "job": "a"}, "1") for name in ("x", "y")]
    assert only({"/api/v1/query": vector(*items)}, value())["error"] == "same_labels"
    said = only({"/api/v1/query": vector(*items)}, value(labels=["__name__"]))
    assert said["rows"] == [["x", 1], ["y", 1]]


def test_the_most_is_accepted_and_one_more_is_refused_with_the_count():
    items = [({"n": str(n)}, "1") for n in range(3)]
    answers = {"/api/v1/query": vector(*items)}
    assert len(only(answers, value(most=3))["rows"]) == 3
    assert only(answers, value(most=2)) == {
        "outcome": "failed",
        "error": "too_many",
        "series": 3,
    }


@pytest.mark.parametrize(
    "counts, series",
    [
        (vector(({}, "123456")), 123456),
        # No more than what was read: of another moment.
        (vector(({}, "2")), None),
        (vector(({}, "NaN")), None),
        (refused(422, "no"), None),
        (vector(), None),
    ],
)
def test_past_its_weight_an_answer_is_counted_by_the_prometheus(
    monkeypatch, counts, series
):
    monkeypatch.setattr(asking, "MAX_VALUE_BYTES", 400)
    many = vector(*(({"n": str(n)}, "1") for n in range(50)))
    answers = {
        at("up # all"): many,
        at("count(\nup # all\n)"): counts,
    }
    said = only(answers, value("up # all", most=2))
    assert (said["error"], said["series"]) == ("too_many", series)
    # Nobody knows whether these are too many.
    assert only(answers, value("up # all"))["error"] == "too_large"


@pytest.mark.parametrize("counted, series", [(4, None), (5, None), (6, 6)])
def test_a_count_is_more_than_what_was_read(counted, series):
    def cut(rows):
        rows.count = 5
        raise asking._Wrong("too_large")

    with pytest.raises(asking._Wrong) as wrong:
        asking._counted(question(value(most=2)), cut, lambda: counted)
    assert wrong.value.answer["series"] == series


@pytest.mark.parametrize(
    "data, error",
    [
        ({"resultType": "string", "result": [NOW, "text"]}, "not_numbers"),
        ({"resultType": "string", "result": [NOW, "42"]}, "not_numbers"),
        ({"result": [NOW, "42"], "resultType": "string"}, "not_numbers"),
        ({"resultType": "matrix", "result": []}, "not_numbers"),
        ({"resultType": ["vector"], "result": []}, "not_numbers"),
        ({"result": [{"metric": {}, "values": [[NOW, "1"]]}]}, "not_numbers"),
        ({"result": [{"metric": {}, "histogram": [NOW, {}]}]}, "not_numbers"),
        ({"result": [{"metric": {}, "value": [NOW, "text"]}]}, "not_numbers"),
        ({"result": [{"metric": {}, "value": 1}]}, "not_prometheus"),
        ({"result": [{"metric": {}, "value": [NOW, 1]}]}, "not_prometheus"),
        ({"result": [{"metric": None}]}, "not_prometheus"),
        ({"result": ["a"]}, "not_prometheus"),
        ({"result": [NOW]}, "not_prometheus"),
        ({}, "not_prometheus"),
        ([], "not_prometheus"),
    ],
)
def test_an_answer_that_is_no_number_per_series(data, error):
    assert only({"/api/v1/query": success(data)}, value())["error"] == error


def test_a_number_of_its_own_is_a_row_without_labels():
    said = only(
        {"/api/v1/query": success({"resultType": "scalar", "result": [NOW, "42"]})},
        value(),
    )
    assert (said["labels"], said["rows"]) == ([], [[42]])


# --- The past ---------------------------------------------------------------------


def ranged(*items):
    return {"/api/v1/query_range": matrix(*items)}


def test_a_moment_without_a_sample_is_null():
    end = 1798675500
    pairs = [[end, "3"], [end - 300, "NaN"], [end - 600, "1"], [end + 300, "9"]]
    server = []
    said = only(ranged(({"a": "b"}, pairs)), past(), server=server)
    assert said["rows"] == [["b", [1, None, 3]]]
    assert (said["step"], said["slots"]) == (300, 3)
    # 12.5 s behind the clock of the Prometheus, and what the round lasted.
    assert 12_500 <= said["age_ms"] < 20_000
    asked = server[0].requests[-1].split(" ")[1]
    assert f"start={end - 600}&end={end}&step=300" in asked


def test_a_past_is_a_list_of_numbers_for_each_series():
    answers = {"/api/v1/query_range": success({"resultType": "vector", "result": []})}
    assert only(answers, past())["error"] == "not_numbers"
    assert only(ranged(), past())["rows"] == []


@pytest.mark.parametrize("which", clock())
@pytest.mark.parametrize("said", [vector(), vector(({}, "NaN"))])
def test_a_prometheus_without_a_clock(which, said):
    assert only({**ranged(), which: said}, past())["error"] == "not_prometheus"


@pytest.mark.parametrize(
    "item, error",
    [
        ({"metric": {}, "histograms": []}, "not_numbers"),
        ({"metric": {}, "values": [[NOW, "1"]], "histograms": []}, "not_numbers"),
        ({"metric": {}, "values": [[1798675201, "1"]]}, "not_prometheus"),
        ({"metric": {}, "values": 5}, "not_prometheus"),
        ({"metric": {}, "values": [["a", "1"]]}, "not_prometheus"),
        ({"metric": {}, "values": [[NOW]]}, "not_prometheus"),
        ({"metric": {}, "values": [[1e999, "1"]]}, "not_prometheus"),
        ({"metric": {}, "values": [[NOW, 1]]}, "not_prometheus"),
    ],
)
def test_a_past_that_cannot_be_read(item, error):
    answers = {"/api/v1/query_range": success({"result": [item]})}
    assert only(answers, past())["error"] == error


def test_a_past_that_is_too_heavy_is_not_counted_by_what_there_is_now(monkeypatch):
    monkeypatch.setattr(asking, "MAX_PAST_BYTES", 400)
    many = [({"n": str(n)}, [[1798675500, "1"]]) for n in range(50)]
    assert only(ranged(*many), past(most=2)) == {
        "outcome": "failed",
        "error": "too_many",
        "series": None,
    }


# --- When it is of ----------------------------------------------------------------


METRIC = {"kind": "metric", "query": "up"}


def test_its_clock_is_asked_once_a_round():
    server = []
    answers = {**ranged(), "/api/v1/query": vector(), "/api/v1/labels": success([])}
    put(answers, past(), value(), METRIC, past(), server=server)
    clocks = [one for one in server[0].requests if "query=time%28%29" in one]
    assert len(clocks) == 2


@pytest.mark.parametrize("part", [0, 0.001, 0.9])
def test_a_prometheus_that_answers_for_thirty_seconds_ago(part):
    """A VictoriaMetrics, whose other clock says whole seconds."""
    known = {**ranged(), "/api/v1/query": vector(), "/api/v1/labels": success([])}
    asked_for = 1798675470.05 + part
    said = put({**known, **clock(asked_for, 1798675500)}, value(), METRIC, past())
    ages = [one["age_ms"] for one in said["answers"]]
    assert all(30_000 <= age < 33_000 for age in ages[:2])
    # Its last slot is one that its answers are whole for.
    last = asked_for - 1798675200
    assert -1 <= ages[2] - 30_000 - last * 1000 < 3000


def test_what_passed_between_its_two_answers_is_no_lag():
    plain, now = clock()
    answers = {
        "/api/v1/query": vector(),
        plain: slow(0.6, vector(({}, str(NOW)))),
        now: vector(({}, str(NOW + 0.6))),
    }
    assert only(answers, value())["age_ms"] < 500


def test_the_lag_is_right_even_when_the_answers_are_slow_to_come():
    (plain, _said), (now, said) = clock(NOW - 30, math.floor(NOW)).items()
    answers = {"/api/v1/query": vector(), now: slow(1.5, said)}
    assert 30_000 <= only({**clock(NOW - 30), **answers}, value())["age_ms"] < 31_000


@pytest.mark.parametrize(
    "ahead, passed, lag",
    [
        *((0, 0.1, 0), (0.1, 0.1, 0), (4, 5, 0)),
        # The clock of a Windows machine says a little less than what passed.
        *((0.6, 0.585, 0), (30, 0, 30)),
        *((29.01, 0.01, 30), (30, 0.01, 30), (35, 5.1, 30), (30.2, 1, 30)),
        # Told otherwise.
        *((9.5, 0.1, 10), (59.2, 0.1, 60), (45, 0.2, 45)),
    ],
)
def test_how_far_behind_it_answers(ahead, passed, lag):
    assert asking._lag(ahead, passed) == lag


def test_numbers_are_dated_from_before_they_were_asked_for():
    """They are of the moment that the Prometheus read the question."""
    known = {"/api/v1/labels": success([])}
    late = {**known, "/api/v1/query": slow(0.6, vector())}
    for one in (value(), METRIC):
        assert 580 <= only(late, one)["age_ms"] < 3000
    late = {**clock(1798675500, 1798675500), "/api/v1/query_range": slow(0.6, matrix())}
    assert 580 <= only(late, past())["age_ms"] < 3000
    # And its clock is of the moment that it was asked.
    late = clock(1798675500, 1798675500)
    late = {**ranged(), **late, at("time()"): slow(0.6, late[at("time()")])}
    assert 580 <= only(late, past())["age_ms"] < 3000


# --- What there is ------------------------------------------------------------------


NAMES = "/api/v1/label/__name__/values"


def names(**more):
    return {"kind": "names", "most": 100, **more}


def test_the_names_that_hold_a_text_whatever_the_case():
    server = []
    answers = {NAMES: success(["b_HTTP", "a_http", "c"])}
    said = only(answers, names(query="Http"), server=server)
    assert [row[0] for row in said["rows"]] == ["a_http", "b_HTTP"]
    assert said["count"] == 2
    (asked,) = [one for one in server[0].requests if "__name__" in one]
    # The last hour, by its clock.
    assert "?start=1798671913&end=1798675513 " in asked
    said = only(answers, names(most=1))
    assert ([row[0] for row in said["rows"]], said["count"]) == (["a_http"], 3)


def test_names_are_cut_by_their_weight_and_counted_whole(monkeypatch):
    monkeypatch.setattr(asking, "MAX_NAMES_BYTES", 100)
    answers = {NAMES: success([f"name_{n}" for n in range(9)])}
    said = only(answers, names())
    assert (len(said["rows"]), said["count"]) == (3, 9)


def test_what_a_metric_is_comes_from_its_family():
    known = {
        "a": [{"type": "histogram", "unit": "", "help": "h" * 300}],
        "b_total": [{"type": "counter", "unit": None, "help": "its own"}],
        "b": [{"type": "gauge"}],
        "c": [],
        "d": "text",
        "e": ["text"],
    }
    listed = ["a_bucket", "a_other", "b_total", "c", "d", "e"]
    answers = {NAMES: success(listed), "/api/v1/metadata": success(known)}
    none = (None, None, None)
    assert only(answers, names())["rows"] == [
        ["a_bucket", "histogram", None, "h" * 200],
        ["a_other", *none],
        ["b_total", "counter", None, "its own"],
        ["c", *none],
        ["d", *none],
        ["e", *none],
    ]


@pytest.mark.parametrize("about", [ok(b"", status=404), ok(b"text"), success([])])
def test_a_prometheus_that_describes_no_metric(about):
    answers = {NAMES: success(["a"]), "/api/v1/metadata": about}
    assert only(answers, names())["rows"] == [["a", None, None, None]]


@pytest.mark.parametrize("listed", [{"a": 1}, [1], "a"])
def test_a_list_that_is_none(listed):
    answers = {NAMES: success(listed)}
    assert only(answers, names())["error"] == "not_prometheus"


def test_the_labels_of_a_metric_with_their_first_values():
    values = [f"{n:03}" + "x" * 300 for n in range(50)]
    server = []
    answers = {
        at('count(\n{a="b"}\n)'): vector(({}, "7")),
        "/api/v1/labels": success(["__name__", "pod", "service.name"]),
        "/api/v1/label/pod/values": success(values),
    }
    said = only(answers, {"kind": "metric", "query": '{a="b"}'}, server=server)
    del said["age_ms"]
    assert said == {
        "outcome": "answered",
        "series": 7,
        "columns": ["label", "values", "first"],
        "rows": [
            ["pod", 50, [one[:200] for one in values[:20]]],
            # Not a name that an address takes as it is.
            ["service.name", None, []],
        ],
        "count": 2,
    }
    for request in server[0].requests:
        if "/label" in request:
            assert "?match%5B%5D=%7Ba%3D%22b%22%7D&start=" in request


def test_a_value_may_read_like_the_name_of_a_metric():
    answers = {
        "/api/v1/query": vector(),
        "/api/v1/labels": success(["pod"]),
        "/api/v1/label/pod/values": success(["__name__", "worker"]),
    }
    assert only(answers, METRIC)["rows"] == [["pod", 2, ["__name__", "worker"]]]


def test_the_name_of_a_metric_is_none_of_its_labels():
    """Wherever the list has it: capital letters come first."""
    many = [f"L{n}" for n in range(36)]
    answers = {
        "/api/v1/query": vector(),
        "/api/v1/labels": success([*many, "__name__"]),
        **{f"/api/v1/label/{name}/values": success([]) for name in many},
    }
    said = only(answers, {"kind": "metric", "query": "up"})
    assert ([row[0] for row in said["rows"]], said["count"]) == (many[:35], 36)


def test_a_metric_that_is_gone():
    answers = {"/api/v1/query": vector(), "/api/v1/labels": success([])}
    said = only(answers, {"kind": "metric", "query": "gone"})
    assert (said["series"], said["rows"], said["count"]) == (0, [], 0)


# --- When it does not answer ----------------------------------------------------------


@pytest.mark.parametrize(
    "answer, said",
    [
        (refused(400, "no such function"), ("bad_query", "no such function")),
        (refused(422, "too heavy", "execution"), ("bad_query", "too heavy")),
        (refused(422, "no " * 300), ("bad_query", ("no " * 300)[:500])),
        (refused(400, "http://u:p@proxy:1/ said no"), ("bad_query", None)),
        (refused(400, ""), ("bad_query", None)),
        (refused(400, None), ("bad_query", None)),
        (refused(400, {"a": 1}), ("bad_query", None)),
        (
            refused(400, "error at (time=1798675, step=300): timeout is no function"),
            ("bad_query", "error at (time=1798675, step=300): timeout is no function"),
        ),
        (
            refused(422, "error at (step=300): request timeout reached: 10 s", "422"),
            ("too_slow", None),
        ),
        (refused(422, "timeout exceeded at the start", "422"), ("too_slow", None)),
        (
            refused(400, "invalid expression: timeout exceeded"),
            ("bad_query", "invalid expression: timeout exceeded"),
        ),
        (refused(503, "query timed out", "timeout"), ("too_slow", None)),
        (refused(503, "starting", "unavailable"), ("http_error", None)),
        (ok(b"[]", status=400), ("http_error", None)),
        (ok(b"{", status=422), ("http_error", None)),
        (ok(b"", status=302), ("http_error", None)),
        (ok(b"", status=404), ("not_prometheus", None)),
        (ok(b"", status=403), ("auth_failed", None)),
        (ok(b"<html>"), ("not_prometheus", None)),
        (b"SSH-2.0\r\n", ("not_prometheus", None)),
        (ok(b"{}")[:-1], ("refused", None)),
        (b"", ("refused", None)),
    ],
)
def test_why_a_question_has_no_answer(answer, said):
    # The second one is answered, so the first keeps its own reason.
    answers = {
        at("a"): answer,
        "/api/v1/query": vector(),
    }
    first, second = put(answers, value("a"), value("b"))["answers"]
    assert (first["error"], first.get("message")) == said
    assert first["outcome"] == "failed" and second["outcome"] == "answered"
    assert first.get("http_status") == (
        int(answer.split(b" ")[1])
        if said[0] in ("http_error", "auth_failed") or b" 404 " in answer
        else None
    )


@pytest.mark.parametrize(
    "said, kept",
    [
        ("1:5: parse error in [5m:30s] of job:up:rate5m", None),
        ("no route to 10.1.2.3:9090, nor 10.1.2.4", "no route to ..., nor ..."),
        ("[fe80::1]:9090 and [::1] are down", "... and ... are down"),
        (
            "from 2001:db8::1 or 1:2:3:4:5:6:7:8, at 10:20:30",
            "from ... or ..., at 10:20:30",
        ),
        ("db:9 and db-1.lan:80 at 1:5: no", "... and ... at 1:5: no"),
        ('two of {instance="db-1.lan:9100"}', 'two of {instance="..."}'),
    ],
)
def test_the_machines_a_message_names_stay_there(said, kept):
    answers = {"/api/v1/query": refused(400, said)}
    assert only(answers, value())["message"] == (kept or said)


@pytest.mark.parametrize(
    "said",
    [
        one * (60_000 // len(one))
        for one in ("a", "1", "1.2.3.", "a.:", ":", "a:", "1:")
    ],
    # Windows has no room for these in the name of a test.
    ids=range(7),
)
def test_a_long_message_is_read_at_once(said):
    started = time.monotonic()
    assert only({"/api/v1/query": refused(400, said)}, value())["error"] == "bad_query"
    assert time.monotonic() - started < 2


def test_an_answer_that_some_of_its_machines_did_not_give():
    """A cluster says so before the numbers, or after: a sum is then too low."""
    data = {"result": [{"metric": {}, "value": [NOW, "1"]}]}
    for first, last in (("isPartial", "data"), ("data", "isPartial")):
        for partial in (True, False):
            said = {"isPartial": partial, "data": data}
            body = {"status": "success", first: said[first], last: said[last]}
            answers = {"/api/v1/query": ok(json.dumps(body).encode())}
            word = only(answers, value()).get("error")
            assert word == ("partial" if partial else None)


TEN_REMARKS = [f'PromQL warning: no bucket label "le" for "m{i}"' for i in range(10)]


@pytest.mark.parametrize(
    "warnings, error",
    [
        (["receive series from a store: rpc error: code = Unavailable"], "partial"),
        (["PromQL info: no counter", "remote_read: connection refused"], "partial"),
        ([{"PromQL warning": 1}], "partial"),
        (["PromQL warning: quantile value should be between 0 and 1"], None),
        # Ten at most are sent, whichever they are: all of them read, or not.
        (TEN_REMARKS, None),
        ([*TEN_REMARKS, "1 more warning annotations omitted"], "partial"),
        ([*TEN_REMARKS, "3 more annotations omitted"], "partial"),
        ([*TEN_REMARKS[1:], "remote_read: connection refused"], "partial"),
        # What a Prometheus says beside a list, and never beside figures.
        (["not implemented"], "partial"),
        ([], None),
        (None, None),
        ("a text", None),
    ],
)
def test_a_store_that_did_not_answer_is_no_remark_on_the_query(warnings, error):
    data = {"resultType": "vector", "result": [{"metric": {}, "value": [NOW, "1"]}]}
    for members in (("data", "warnings"), ("warnings", "data")):
        said = {"data": data, "warnings": warnings}
        body = {"status": "success", **{name: said[name] for name in members}}
        answers = {"/api/v1/query": ok(json.dumps(body).encode())}
        assert only(answers, value()).get("error") == error


@pytest.mark.parametrize(
    "warnings, error",
    [
        # A Prometheus that reads a remote store, which it asks for no list.
        (["not implemented"], None),
        (["not implemented", "PromQL info: a remark"], None),
        # The same words of a store that was asked, and did not answer.
        (["fetch label names from store a: not implemented"], "partial"),
        (["not implemented", "fetch label names from store a: gone"], "partial"),
        (["not implemented: a store"], "partial"),
        (["not implemented\n"], "partial"),
    ],
)
def test_the_lists_beside_a_remote_read_are_answered(warnings, error):
    def listed(*data):
        body = {"status": "success", "data": data, "warnings": warnings}
        return ok(json.dumps(body).encode())

    answers = {
        NAMES: listed("up"),
        "/api/v1/query": vector(({}, "3")),
        "/api/v1/labels": listed("__name__", "job"),
        "/api/v1/label/job/values": listed("a", "b"),
    }
    said = only(answers, names())
    assert (said.get("error"), said.get("count")) == (error, None if error else 1)
    said = only(answers, {"kind": "metric", "query": "up"})
    assert (said.get("error"), said.get("rows")) == (
        error,
        None if error else [["job", 2, ["a", "b"]]],
    )


def test_when_nothing_there_is_a_prometheus_it_is_said_once():
    answers = dict.fromkeys([*clock(), "/api/v1/query"], ok(b"", status=502))
    assert put(answers, value("a"), value("b")) == {
        "outcome": "failed",
        "error": "http_error",
        "http_status": 502,
    }


def test_nothing_more_is_asked_of_a_machine_that_does_not_listen(monkeypatch):
    with ExporterServer(b"") as there:
        port = there.port
    tried = []
    reader = Reader()
    whole = reader.ask
    monkeypatch.setattr(reader, "ask", lambda *a: tried.append(1) or whole(*a))
    questions = [question({**value(), "id": str(n)}) for n in range(50)]
    target = endpoint({**CONNECTION, "port": port}, "a/b")
    said = ask(reader, target, "127.0.0.1", questions, 10)
    assert said == {"outcome": "failed", "error": "refused"}
    # A machine can take seconds to refuse a connection: one waits, not four.
    assert len(tried) == 1


@pytest.mark.parametrize("status", [401, 403])
def test_a_sign_in_that_is_refused_is_tried_once_a_round(status):
    server = []
    answers = dict.fromkeys([*clock(), "/api/v1/query"], ok(b"", status=status))
    said = put(answers, *[value(f"up{n}") for n in range(50)], server=server)
    assert said == {"outcome": "failed", "error": "auth_failed", "http_status": status}
    assert len(server[0].requests) == 1


def test_a_query_that_is_refused_leaves_the_others():
    answers = {at("mine"): vector(({}, "1")), at("theirs"): ok(b"", status=403)}
    said = put(answers, value("theirs"), *[value("mine")] * 8)
    words = [(one["outcome"], one.get("error")) for one in said["answers"]]
    assert words == [("failed", "auth_failed"), *[("answered", None)] * 8]


def test_a_machine_that_answers_nothing_is_not_a_slow_question(monkeypatch):
    """Some of its questions had their whole time spent waiting for the first."""
    tried = []

    def silent(_target, _address, deadline, *_args):
        tried.append(1)
        time.sleep(max(deadline - time.monotonic(), 0) + 0.3)
        raise Failed("timeout")

    reader = Reader()
    monkeypatch.setattr(reader, "ask", silent)
    questions = [question({**value(), "id": str(n)}) for n in range(9)]
    target = endpoint({**CONNECTION, "port": 9090, "timeout": 1}, "a/b")
    said = ask(reader, target, "127.0.0.1", questions, 10)
    assert said == {"outcome": "failed", "error": "timeout"}
    assert len(tried) == 1


def test_a_connection_lost_after_some_answers():
    """The rest of the round is not asked, and what was answered stays."""
    with ExporterServer(b"") as nobody:
        gone = nobody.port

    class LosesIt(Reader):
        lock = threading.Lock()
        left = 3

        def ask(self, target, *args):
            with self.lock:
                said = super().ask(target, *args)
                self.left -= 1
                if self.left == 0:
                    # After its clock and one question.
                    target.port = gone
                return said

    questions = [question({**value(), "id": str(n)}) for n in range(9)]
    with ExporterServer(vector(({}, "1"))) as server:
        target = endpoint({**CONNECTION, "port": server.port}, "a/b")
        said = ask(LosesIt(), target, "127.0.0.1", questions, 10)
    assert said["outcome"] == "asked"
    words = [(one["outcome"], one.get("error")) for one in said["answers"]]
    assert words.count(("answered", None)) == 1
    assert ("failed", "refused") in words
    assert set(words[5:]) == {("not_asked", "no_answer")}


def test_an_address_that_is_refused_is_never_asked():
    target = endpoint({**CONNECTION, "port": 9090}, "a/b")
    said = ask(Reader(), target, "169.254.169.254", [question(value())], 10)
    assert said == {"outcome": "not_asked", "error": "invalid_target"}


# --- What it may weigh -----------------------------------------------------------------


def test_labels_that_no_two_series_share_are_refused_before_they_are_laid_out():
    """A row has a place for each label of the others."""
    items = [({f"l{n}x{at}": "a" for at in range(30)}, "1") for n in range(101)]
    answers = {"/api/v1/query": vector(*items)}
    assert only(answers, value(most=200))["error"] == "too_large"
    assert len(only({"/api/v1/query": vector(*items[:100])}, value())["rows"]) == 100


def test_the_answers_of_a_round_share_one_room(monkeypatch):
    heavy = vector(({"n": "x" * 1500}, "1"))
    monkeypatch.setattr(asking, "MAX_ROUND_BYTES", 3500)
    said = put({"/api/v1/query": heavy}, *[value()] * 5)["answers"]
    words = [one.get("error") for one in said]
    assert (words.count(None), words.count("too_large")) == (2, 3)


def test_no_thread_is_left_behind():
    def names():
        return [one.name for one in threading.enumerate()]

    before = names().count("prometheus-lookup")
    for _ in range(5):
        put({"/api/v1/query": slow(2, b"")}, *[value()] * 4, seconds=0.2)
    assert names().count("prometheus-lookup") == before


# --- Its time ---------------------------------------------------------------------------


def slow(seconds, answer):
    def later(connection):
        time.sleep(seconds)
        connection.sendall(answer)

    return later


def test_a_slow_question_costs_its_own_time_alone():
    answers = {
        at("slow"): slow(3, vector()),
        "/api/v1/query": vector(),
    }
    started = time.monotonic()
    first, second = put(answers, value("slow"), value("b"), timeout=1)["answers"]
    assert time.monotonic() - started < 2.5
    assert (first["error"], second["outcome"]) == ("too_slow", "answered")


def test_all_the_requests_of_a_question_share_its_time():
    listed = [f"l{n}" for n in range(20)]
    answers = {
        "/api/v1/query": vector(),
        "/api/v1/labels": success(listed),
        **{f"/api/v1/label/{n}/values": slow(0.2, success([])) for n in listed},
    }
    started = time.monotonic()
    first, second = put(answers, METRIC, value(), timeout=1)["answers"]
    assert 0.9 < time.monotonic() - started < 2
    assert (first["error"], second["outcome"]) == ("too_slow", "answered")


def test_a_prometheus_is_told_the_time_a_question_has_left():
    server = []
    (plain, said), _now = clock().items()
    answers = {plain: slow(1, said), "/api/v1/query_range": matrix()}
    put(answers, past(), server=server)
    given = [int(re.search(r"timeout=(\d+)ms", one)[1]) for one in server[0].requests]
    assert 4900 < given[0] <= 5000
    assert 3000 < given[2] <= given[1] <= 4000


def test_nobody_waits_for_the_clock_past_its_own_time():
    target = endpoint({**CONNECTION, "port": 9090, "timeout": 1}, "a/b")
    of_the_round = asking._Round(None, target, "127.0.0.1", 10)
    of_the_round.reached = True
    started = time.monotonic()
    with of_the_round.time, pytest.raises(asking._Wrong) as wrong:
        asking._Source(of_the_round).clock()
    assert 0.9 < time.monotonic() - started < 2
    assert wrong.value.answer == {"outcome": "failed", "error": "too_slow"}


def test_a_round_ends_whatever_the_time_of_a_question():
    def drips(connection):
        for _ in range(40):
            connection.sendall(b"H")
            time.sleep(0.1)

    started = time.monotonic()
    said = put({"/api/v1/query": drips}, *[value()] * 9, seconds=0.6, timeout=5)
    assert time.monotonic() - started < 2
    assert {one["outcome"] for one in said["answers"]} == {"failed", "not_asked"}


def test_too_slow_is_not_down(monkeypatch):
    """It took the connection: the query is long, or it hangs. A machine that
    says nothing at all is another thing."""
    never = {"/api/v1/query": slow(3, b"")}
    for given in ({"timeout": 1}, {"seconds": 1}):
        assert only(never, value(), **given) == {
            "outcome": "failed",
            "error": "too_slow",
        }

    def silent(*_args):
        raise Failed("timeout")

    monkeypatch.setattr(node_exporter_read, "_connect", silent)
    assert put(never, value()) == {"outcome": "failed", "error": "timeout"}


def test_a_thread_that_did_not_come_back(monkeypatch):
    monkeypatch.setattr(asking, "_LAST_WORD", 0)
    held = threading.Event()
    monkeypatch.setitem(
        asking._KINDS, "value", lambda *_a: held.wait(20) and ({}, None)
    )
    assert only({}, value(), seconds=0.2)["error"] == "too_slow"
    held.set()


def test_the_questions_the_round_has_no_time_for():
    answers = {"/api/v1/query": slow(0.4, vector())}
    questions = [value(str(n)) for n in range(16)]
    said = put(answers, *questions, seconds=1)["answers"]
    words = [one.get("error") for one in said]
    # Two times four, the four that were under way without their whole time, and
    # the rest: all of these begin the next round.
    assert words[:4] == [None] * 4
    assert words[8:] == ["no_time"] * 8
    assert {one["outcome"] for one in said[8:]} == {"not_asked"}
    assert [one["id"] for one in said] == [str(n) for n in range(16)]


def test_four_questions_at_a_time():
    lock = threading.Lock()
    now = {"open": 0, "most": 0}

    def counted(connection):
        with lock:
            now["open"] += 1
            now["most"] = max(now["most"], now["open"])
        time.sleep(0.05)
        with lock:
            now["open"] -= 1
        connection.sendall(vector())

    put({"/api/v1/query": counted}, *(value(str(n)) for n in range(20)))
    assert now["most"] == 4


def test_what_breaks_here_is_not_said_of_the_prometheus(monkeypatch):
    def broken(*_args):
        raise MemoryError("planted")

    monkeypatch.setattr(asking, "send", broken)
    with pytest.raises(MemoryError):
        put({}, value())


def test_the_path_before_the_api():
    server = []
    said = only(
        {"/select/0/prometheus/api/v1/query": vector(({}, "5"))},
        value(labels=[]),
        server=server,
        path="/select/0/prometheus",
    )
    assert said["outcome"] == "answered"
    assert server[0].requests[0].startswith("GET /select/0/prometheus/api/v1/query?")
