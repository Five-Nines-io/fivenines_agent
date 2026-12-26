"""What a Prometheus is asked, and how its answers are read, against real little
servers."""

import errno
import gc
import http.client
import json
import threading
import time
import tracemalloc
import weakref
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from fivenines_agent import node_exporter_read
from fivenines_agent import prometheus_read as reading
from fivenines_agent.node_exporter_read import Reader, endpoint
from fivenines_agent.prometheus_read import NoList, address_of, look
from tests.exporter_server import ExporterServer, certificate, ok, reset

LIST = "/api/v1/targets"
QUERIES = [
    f"/api/v1/query?query=last_over_time({metric}[1h])"
    for metric in ("node_uname_info", "node_exporter_build_info")
]
METADATA = [
    f"/api/v1/targets/metadata?metric={metric}"
    for metric in ("node_uname_info", "node_exporter_build_info")
]
REFUSED = ok(b"unsupported path", status=400)


def scraped(host, job="linux", health="up", port=9100, **changes):
    """A target of the list."""
    instance = f"{host}:{port}"
    return {
        "discoveredLabels": {"__address__": instance},
        "labels": {"instance": instance, "job": job},
        "scrapePool": "pool",
        "scrapeUrl": f"http://{instance}/metrics",
        "lastError": "",
        "health": health,
        **changes,
    }


def success(data):
    return {"status": "success", "data": data}


def listing(*targets):
    return success({"activeTargets": list(targets), "droppedTargets": []})


def series(*targets, **more):
    """What a query brings about `targets`."""
    result = [
        {"metric": {"__name__": "x", **one["labels"], **more}, "value": [1, "1"]}
        for one in targets
    ]
    return success({"resultType": "vector", "result": result})


def items(*targets):
    """What the metadata brings about `targets`."""
    return success([{"target": one["labels"], "type": "gauge"} for one in targets])


# A user and a password, as they stand in an address.
SIGN_IN = "user:planted@"


def page(answer):
    return ok(answer if isinstance(answer, bytes) else json.dumps(answer).encode())


def prometheus(targets, asked=None):
    """The answers of a Prometheus with these targets, none a node_exporter but
    for what `asked` says."""
    answers = {LIST: page(listing(*targets))}
    answers.update({path: page(series()) for path in QUERIES})
    answers.update({path: page(items()) for path in METADATA})
    return {**answers, **(asked or {})}


def entry(port, **changes):
    return {
        "scheme": "http",
        "host": "prometheus.lan",
        "port": port,
        "path": "/",
        "timeout": 5,
        "verify_ssl": True,
        **changes,
    }


def ask(server, **changes):
    what = endpoint(entry(server.port, **changes), "application/json")
    return look(Reader(), what, "127.0.0.1", time.monotonic() + what.timeout)


def found(answers, **changes):
    with ExporterServer(answers) as server:
        return ask(server, **changes)


def refusal(answers, **changes):
    with pytest.raises(NoList) as raised:
        found(answers, **changes)
    assert raised.value.answer.pop("outcome") == "failed"
    return raised.value.answer


def hosts(addresses):
    return [host for _scheme, host, _port, _path in addresses]


def jobs(answer):
    return [(name, hosts(addresses)) for name, addresses in answer.jobs]


# --- Which ones are node_exporters -------------------------------------------


def test_every_question_is_asked_behind_the_path():
    answers = {"/prom" + path: a for path, a in prometheus([scraped("a")]).items()}
    with ExporterServer(answers) as server:
        assert ask(server, path="/prom").told_by == "query"
        asked = [request.split(" ")[1] for request in server.requests]
    assert asked[0] == "/prom/api/v1/targets?state=active"
    assert sorted(asked[1:]) == [
        "/prom/api/v1/query?query=last_over_time%28node_exporter_build_info%5B1h%5D%29",
        "/prom/api/v1/query?query=last_over_time%28node_uname_info%5B1h%5D%29",
        "/prom/api/v1/targets/metadata?metric=node_exporter_build_info",
        "/prom/api/v1/targets/metadata?metric=node_uname_info",
        "/prom/metrics",
    ]


@pytest.mark.parametrize("path", QUERIES + METADATA)
def test_each_question_finds_a_server_by_itself(path):
    one, other = scraped("a"), scraped("b")
    tell = series if path in QUERIES else items
    answer = found(prometheus([one, other], {path: page(tell(other))}))
    assert jobs(answer) == [("linux", ["b"])]
    assert answer.told_by == "query"


@pytest.mark.parametrize("path", QUERIES + METADATA)
def test_one_question_that_answers_is_enough(path):
    refused = {other: REFUSED for other in QUERIES + METADATA if other != path}
    answer = found(prometheus([scraped("a", port=9200), scraped("b")], refused))
    # Told, and neither is one: the port decides nothing.
    assert answer.jobs == []
    assert answer.told_by == ("query" if path in QUERIES else "metadata")


def test_the_metadata_of_another_metric_tells_nothing():
    """Something on the way dropped the question."""
    a, b = scraped("a", port=9104), scraped("b", port=9200)
    about = success(
        [
            {"target": a["labels"], "metric": "mysql_up", "type": "gauge"},
            {"target": b["labels"], "metric": "node_uname_info", "type": "gauge"},
        ]
    )
    asked = {path: page(about) for path in METADATA}
    assert jobs(found(prometheus([a, b], asked))) == [("linux", ["b"])]


@pytest.mark.parametrize("at", [0, 1])
def test_each_metadata_question_is_about_its_own_metric(at):
    one = scraped("a", port=9200)
    metric = ("node_uname_info", "node_exporter_build_info")[at]
    about = success([{"target": one["labels"], "metric": metric}])
    asked = {METADATA[at]: page(about)}
    assert jobs(found(prometheus([one], asked))) == [("linux", ["a"])]


def test_what_the_questions_say_is_put_together():
    targets = [scraped(name) for name in "abcde"]
    asked = {
        path: page(tell(one))
        for path, tell, one in zip(
            QUERIES + METADATA, [series, series, items, items], targets, strict=False
        )
    }
    assert jobs(found(prometheus(targets, asked))) == [("linux", ["a", "b", "c", "d"])]


def test_the_port_tells_when_nothing_else_does():
    targets = [scraped("a"), scraped("b", port=9200), scraped("c", "other", "down")]
    answer = found(prometheus(targets, dict.fromkeys(QUERIES + METADATA, REFUSED)))
    assert (answer.told_by, jobs(answer)) == (None, [("linux", ["a"])])
    assert hosts(answer.unanswered) == ["c"]


def test_a_series_holds_every_label_of_its_target():
    same = scraped("a", port=1)
    more = {**same, "labels": {**same["labels"], "rack": "4"}, "scrapeUrl": "http://b/"}
    asked = {QUERIES[0]: page(series(same, nodename="web"))}
    assert jobs(found(prometheus([more, same], asked))) == [("linux", ["a"])]
    # The second target's own series finds the first one too: it holds them all.
    asked = {QUERIES[0]: page(series(more, nodename="web"))}
    assert jobs(found(prometheus([more, same], asked))) == [("linux", ["b", "a"])]


def test_sets_of_labels_that_share_their_rarest():
    """rack is the rarest of a and of b, and each has one the other lacks."""
    more = {"a": "rack row", "b": "rack site", "c": "row site", "d": "row site zone"}
    targets = []
    for host, names in more.items():
        one = scraped(host)
        labels = {
            "instance": "same",
            "job": "linux",
            **dict.fromkeys(names.split(), "1"),
        }
        targets.append({**one, "labels": labels})
    sort = reading._Targets.sort
    with patch.object(
        reading._Targets, "sort", autospec=True, side_effect=sort
    ) as seen:
        for one, expected in zip(targets, ["a", "b", "c", "cd"], strict=True):
            asked = {QUERIES[0]: page(series(one))}
            assert jobs(found(prometheus(targets, asked))) == [("linux", [*expected])]
    assert seen.call_count == 4


def test_one_instance_under_many_sets_of_labels():
    """What is held of them grows with their number, not with its square, and
    each series is compared with a few of them."""

    def one(n):
        labels = {"instance": "same", "job": "linux", f"label_{n}": "1"}
        return {**scraped(f"h{n}"), "labels": labels}

    targets = [one(n) for n in range(4000)]
    tracemalloc.start()
    kept = reading._Targets()
    for target in targets:
        kept.add(target)
    kept.sort()
    held, _most = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    assert held < 8_000_000
    metric = {"instance": "same", "job": "linux", "label_7": "1", "label_9": "1"}
    told = set(kept.of_series({"metric": metric}))
    ((_name, addresses),), _unanswered, _counts = kept.sorted_out(told)
    assert hosts(addresses) == ["h7", "h9"]
    compared = []

    class Counted(dict):
        def keys(self):
            compared.append(1)
            return super().keys()

    for target in targets:
        assert len(set(kept.of_series({"metric": Counted(target["labels"])}))) == 1
    assert len(compared) < 3 * len(targets)


def test_a_target_without_an_instance():
    bare = {**scraped("a"), "labels": {"job": "linux"}}
    empty = {**scraped("b"), "labels": {"job": "linux", "instance": ""}}
    about_all = page(series({"labels": {"job": "linux"}}, empty))
    assert found(prometheus([bare, empty], {QUERIES[0]: about_all})).jobs == []
    told = {METADATA[1]: page(items(bare))}
    assert jobs(found(prometheus([bare, empty], told))) == [("linux", ["a"])]


# --- The jobs and the unanswered ----------------------------------------------


def told(*targets):
    """The answers in which every one of `targets` is a node_exporter."""
    return prometheus(targets, {QUERIES[0]: page(series(*targets))})


def test_jobs_come_in_prometheus_order_each_address_once():
    answer = found(
        told(
            scraped("z", "last"),
            scraped("a", "first"),
            scraped("z", "first"),
            scraped("a", "first", scrapePool="again"),
        )
    )
    assert jobs(answer) == [("last", ["z"]), ("first", ["a", "z"])]
    assert answer.counts == {"active": 4, "found": 2, "unanswered": 0}


@pytest.mark.parametrize(
    "name",
    [
        f"{SIGN_IN}web:9100",
        "user:planted%40web:9100",
        "user:planted%2540web:9100",
        "http://web/?token=planted",
        "http%3A%2F%2Fweb%2F%3Ftoken%3Dplanted",
        "http%3a//web/?token=planted",
        "http%253A%252F%252Fweb",
        "web:9100/metrics?token=planted",
        "web%3Ftoken=planted",
        "web%253ftoken=planted",
        "token=planted",
        "a;planted",
        "a?planted",
        "a@planted",
        "a&planted",
        "a#planted",
        "user:planted\uff20web",
        "a:/planted",
        "a\nb",
        "user:planted",
    ],
)
def test_the_name_of_a_job_with_another_sign(name):
    one = scraped("a")
    for named in (
        {"labels": {**one["labels"], "job": name}},
        {"labels": {"instance": "a"}, "scrapePool": name},
    ):
        assert jobs(found(told({**one, **named}))) == [(None, ["a"])]


@pytest.mark.parametrize(
    "name",
    [
        "linux",
        "Web 01, eu-west (prod) [a]",
        "serviceMonitor/monitoring/node-exporter/0",
        "x//y",
        "a.b_c+d*",
        "\u00e9quipe \u6771\u4eac",
    ],
)
def test_the_name_of_a_job_is_said_whole(name):
    one = scraped("a")
    one["labels"]["job"] = name
    assert jobs(found(told(one))) == [(name, ["a"])]


def test_the_name_of_a_job():
    def one(host, labels, pool="pool"):
        labels = {"instance": host, **labels}
        return {**scraped(host), "labels": labels, "scrapePool": pool}

    answer = found(
        told(
            one("a", {"job": "x"}),
            one("b", {}),
            one("c", {"job": ""}, "x"),
            one("d", {}, None),
            one("e", {"job": f"http://{SIGN_IN}host"}),
            one("f", {"job": f"{SIGN_IN}host"}),
            one("g", {"job": "x:\0//planted"}),
            one("h", {"job": "y" * 200 + "1"}),
            one("i", {"job": "y" * 200 + "2"}),
            one("j", {"job": "\ud800"}),
        )
    )
    assert jobs(answer) == [
        ("x", ["a", "c"]),
        ("pool", ["b"]),
        (None, ["d"]),
        (None, ["e"]),
        (None, ["f"]),
        (None, ["g"]),
        ("y" * 200, ["h"]),
        ("y" * 200, ["i"]),
        (None, ["j"]),
    ]


def test_the_unanswered():
    up = scraped("a", "known", port=1)
    targets = [
        up,
        scraped("b", "known", "down", port=2),
        scraped("b", "known", "unknown", port=2),
        # Up, as another job's.
        scraped("a", "known", "down", port=1, scrapePool="x"),
        scraped("c", "other", "down"),
        scraped("d", "other", "down", port=3),
        {**scraped("e", "known", "down"), "scrapeUrl": "http://e:9100/federate"},
        {**scraped("f", "known", "down"), "scrapeUrl": "http://u:p%40f:9100/"},
    ]
    asked = {QUERIES[0]: page(series(up))}
    answer = found(prometheus(targets, asked))
    assert hosts(answer.unanswered) == ["b", "c"]
    assert answer.counts == {"active": 8, "found": 1, "unanswered": 2}


@pytest.mark.parametrize(
    "url, address",
    [
        ("http://a:9100/metrics", ("http", "a", 9100, "/metrics")),
        ("http://a", ("http", "a", 80, "/")),
        ("https://a", ("https", "a", 443, "/")),
        ("https://a/x?collect[]=cpu#y", ("https", "a", 443, "/x")),
        ("http://a_b-c.D:1?x", ("http", "a_b-c.d", 1, "/")),
        ("http://[FD00:0:0::7]:9100/m", ("http", "fd00::7", 9100, "/m")),
        ("http://none/", ("http", "none", 80, "/")),
        ("http://[fd00::7]:9100/m", ("http", "fd00::7", 9100, "/m")),
        (f"http://{SIGN_IN}a:9100/m", ("http", "a", 9100, "/m")),
        ("http://user@a/m", ("http", "a", 80, "/m")),
        ("http://a/" + "x" * 1023, ("http", "a", 80, "/" + "x" * 1023)),
        ("http://a/" + "x" * 1024, None),
        # A user and a password that a parser takes for a machine and its page.
        ("http://user:planted%40a:9100/metrics", None),
        ("http://user%40a:9100/metrics", None),
        (f"http://{SIGN_IN}{SIGN_IN}a:9100/metrics", None),
        (f"http://user:12/{SIGN_IN}a:9100/metrics", None),
        (f"http://user:12?{SIGN_IN}a:9100/metrics", None),
        (f"http://user:12#{SIGN_IN}a:9100/metrics", None),
        ("http://user:12/planted%40a:9100/metrics", None),
        ("http://user:12/planted%2540a:9100/metrics", None),
        ("http://user:12?planted%40a:9100/metrics", None),
        ("http://user:12#planted%40a:9100/metrics", None),
        ("http://a/http://b/metrics", None),
        ("http://a/?target=http://b/metrics", ("http", "a", 80, "/")),
        ("http://a/web:9100/x-1.2_~(3)", ("http", "a", 80, "/web:9100/x-1.2_~(3)")),
        ("http://a/http%3A%2F%2Fb%3Ftoken%3Dplanted", None),
        ("http://a/http%253a//b", None),
        ("http://a/m%3Ftoken/planted", None),
        ("http://a/m;planted", None),
        ("http://a/http:/planted", None),
        ("http://a?x=%5B%2Fb%26c;d", ("http", "a", 80, "/")),
        ("http://a/m#x", ("http", "a", 80, "/m")),
        ("http://user:12?planted%252540a:9100/metrics", None),
        ("http://user:12?planted%4", None),
        # Refused at its end, and at once however long it is.
        pytest.param("http://a?" + "%20" * 100_000 + "%4", None, id="long query"),
        ("http://user:12?planted\uff20a", None),
        ("http://a/x=planted/m", None),
        ("http://a/m&planted", None),
        ("http://a/a b", None),
        ("http://a/\u00e9", None),
        ("http://a/\n", None),
        ("http://a\n", None),
        ("http://\u00e9/", None),
        ("http://a b/", None),
        ("http:///metrics", None),
        ("http://a:/metrics", None),
        ("http://a:0/metrics", None),
        ("http://a:65536/metrics", None),
        ("http://a:12x/metrics", None),
        ("http://[fd00::7%25eth0]:9100/m", None),
        ("http://[fd00]:9100/m", None),
        ("http://" + "a" * 254, None),
        ("ftp://a/", None),
        ("a:9100", None),
        ("", None),
        (None, None),
        (12, None),
    ],
)
def test_an_address(url, address):
    assert address_of(url) == address


# --- The product ---------------------------------------------------------------


@pytest.mark.parametrize(
    "text, product",
    [
        ('prometheus_build_info{version="3.17.0"} 1', ("prometheus", "3.17.0")),
        ("prometheus_build_info 1", ("prometheus", None)),
        ('prometheus_build_info{version="a b"} 1', ("prometheus", None)),
        ('prometheus_build_info{version="3.1', (None, None)),
        (
            'vm_app_version{version="victoria-metrics-x",short_version="v1.9.0"} 1',
            ("victoriametrics", "1.9.0"),
        ),
        ('vm_app_version{version="vmagent-x"} 1', ("vmagent", None)),
        ('vm_app_version{version="vmselect-x"} 1', (None, None)),
        ("vm_app_version 1", (None, None)),
        ("node_load1 1", (None, None)),
        # The first that says it.
        (
            'prometheus_build_info{version="3"} 1\nvm_app_version{version="vmagent-x"} 1',
            ("prometheus", "3"),
        ),
        (
            'prometheus_build_info{version="2} 1\nprometheus_build_info{version="3"} 1',
            ("prometheus", "3"),
        ),
    ],
)
def test_the_product(text, product):
    answer = found({**prometheus([]), "/metrics": page(text.encode())})
    assert (answer.product, answer.product_version) == product


def test_the_product_of_a_page_that_did_not_come_whole(monkeypatch):
    said = b'prometheus_build_info{version="3.17.0"} 1\n'

    def product(answer):
        return found({**prometheus([]), "/metrics": answer}).product

    whole = page(said + b"x 1\n" * 1000)
    assert product(whole) == "prometheus"
    assert product(whole[:-1]) is None
    # Its length said twice, not alike.
    assert product(ok(said, f"Content-Length: {len(said) + 9}")) is None
    monkeypatch.setattr(reading, "MAX_ANSWER_BYTES", 2000)
    assert product(whole) is None


# --- The JSON, one item at a time ------------------------------------------------


def text(pieces, framed=True, deadline=None):
    """_Json over `pieces`, bytes or an error."""

    def give():
        for piece in pieces:
            if isinstance(piece, Exception):
                raise piece
            yield piece

    deadline = time.monotonic() + 60 if deadline is None else deadline
    return reading._Json(give(), framed, deadline)


@pytest.mark.parametrize("size", [1, 2, 3, 7, 100_000])
@pytest.mark.parametrize("separators", [(",", ":"), (", ", ": "), (" ,\n", "\t: \r")])
def test_a_list_however_it_is_written_and_cut(size, separators):
    targets = [
        scraped("a", '\u00e9\U0001f600 "\\ ]}', extra=[1, {"a": [[]]}, None, 1.5e3]),
        scraped("b", "x" * 300),
    ]
    whole = {
        "warnings": [],
        "x": {"activeTargets": [1]},
        "data": {"droppedTargets": [{}, 1], "n": 12, "activeTargets": targets, "z": {}},
        "status": "success",
    }
    for ascii_only in (True, False):
        body = json.dumps(whole, separators=separators, ensure_ascii=ascii_only)
        body = body.encode()
        pieces = [body[at : at + size] for at in range(0, len(body), size)]

        def read1(_size, left=iter(pieces)):
            return next(left, b"")

        headers = http.client.HTTPMessage()
        response = SimpleNamespace(
            chunked=True, length=None, headers=headers, read1=read1
        )
        far = time.monotonic() + 60
        got = list(reading._items(response, far, 1 << 20, "activeTargets"))
        assert got == targets


@pytest.mark.parametrize(
    "body",
    [
        b"",
        b"  ",
        b"<!doctype html><html></html>",
        b"[1]",
        b"null",
        b"{}",
        b'{"a" 1}',
        b"{1: 2}",
        b'{"status":"success"}',
        b'{"status":"success","data":null}',
        b'{"status":"success","data":{}}',
        b'{"status":"success","data":{"activeTargets":null}}',
        b'{"status":"success","data":{"activeTargets":[1]}}',
        b'{"status":"success","data":{"activeTargets":[{}]}}',
        b'{"status":"success","data":{"activeTargets":[{"labels":{"a":1}}]}}',
        b'{"status":"success","data":{"activeTargets":[{"labels":{}} {"labels":{}}]}}',
        b'{"status":"success","data":{"activeTargets":[{"labels":{}},]}}',
        b'{"status":"success","data":{"activeTargets":[{"labels":{}}',
        pytest.param(
            b'{"status":"success","data":{"activeTargets":' + b"[" * 100_000,
            id="deep",
        ),
        b'{"status":"error","data":{"activeTargets":[]}}',
        b'{"data":{"activeTargets":[]}}',
        b'{"status":"error","data":{"activeTargets":[{"labels":{"a":"b"}}]',
    ],
)
def test_a_200_that_is_not_prometheus_json(body):
    assert refusal({LIST: ok(body)}) == {"error": "not_prometheus"}


def test_an_error_that_is_cut_is_no_list():
    whole = page(success({"activeTargets": [scraped("a"), scraped("b")]}))
    assert found({**prometheus([]), LIST: whole[:-9]}).truncated is True
    error = whole.replace(b'"success"', b'"failure"')
    assert error != whole
    assert refusal({LIST: error[:-9]}) == {"error": "not_prometheus"}


def test_a_number_at_the_end_of_a_piece_is_not_whole():
    whole = text([b"[1", b"2", b",3]"])
    assert list(whole.items()) == [12, 3]


def test_an_item_that_ends_with_the_connection_counts():
    cut = text([b'[{"a":1}'], framed=False).items()
    assert next(cut) == {"a": 1}
    with pytest.raises(reading._Stopped):
        next(cut)


def test_a_long_item_is_not_read_again_at_each_piece(monkeypatch):
    tried = []
    joined = []
    more = reading._Json._more

    def counted(text, *wanted):
        more(text, *wanted)
        joined.append(len(text._text))

    class Counted(json.JSONDecoder):
        def raw_decode(self, text, at=0):
            tried.append(len(text) - at)
            return super().raw_decode(text, at)

    monkeypatch.setattr(reading._Json, "_decoder", Counted())
    monkeypatch.setattr(reading._Json, "_more", counted)
    body = json.dumps(["x" * 1_000_000]).encode()
    pieces = [body[at : at + 16] for at in range(0, len(body), 16)]
    assert len(list(text(pieces).items())) == 1
    assert sum(tried) < 5 * len(body)
    assert sum(joined) < 5 * len(body)


def test_a_text_already_here_ends_at_the_deadline_too():
    with pytest.raises(TimeoutError):
        next(text([b"[1,2,3]"], deadline=time.monotonic() - 1).items())


# --- A list that is not read to its end -------------------------------------------


def body_of(*targets):
    return json.dumps(listing(*targets)).encode()


HEAD = b"HTTP/1.1 200 OK\r\n"


def cut_short(kept, how):
    """The list of a and b, cut `kept` bytes from its start."""
    body = body_of(scraped("a"), scraped("b"))

    def answer(connection):
        if how == "chunks":
            connection.sendall(HEAD + b"Transfer-Encoding: chunked\r\n\r\n")
            connection.sendall(b"%x\r\n" % len(body) + body[:kept])
        elif how == "end":
            connection.sendall(HEAD + b"\r\n" + body[:kept])
        else:
            length = b"Content-Length: %d\r\n\r\n" % len(body)
            connection.sendall(HEAD + length + body[:kept])
        if how == "reset":
            time.sleep(0.2)
            reset(connection)

    return answer


@pytest.mark.parametrize("how", ["length", "chunks", "end", "reset"])
def test_a_connection_that_breaks_halfway(how):
    first = len(body_of(scraped("a"))) - len(b"], }" + b'"droppedTargets": []}')
    answers = {**told(scraped("a")), LIST: cut_short(first + 20, how)}
    answer = found(answers)
    assert jobs(answer) == [("linux", ["a"])]
    assert answer.counts["active"] == 1
    assert answer.truncated is True
    assert refusal({LIST: cut_short(60, how)}) == {"error": "refused"}


def ends(body, how):
    """An answer that holds `body` whole, and how it ends."""

    def answer(connection):
        if how == "length":
            connection.sendall(HEAD + b"Content-Length: %d\r\n\r\n" % (len(body) + 9))
            connection.sendall(body)
        elif how in ("no last chunk", "last chunk"):
            connection.sendall(HEAD + b"Transfer-Encoding: chunked\r\n\r\n")
            connection.sendall(b"%x\r\n%s\r\n" % (len(body), body))
            if how == "last chunk":
                connection.sendall(b"0\r\n\r\n")
        elif isinstance(how, bytes):
            connection.sendall(HEAD + how + b"\r\n\r\n" + body)
        else:
            connection.sendall(HEAD + b"\r\n" + body)

    return answer


@pytest.mark.parametrize(
    "how",
    [
        "length",
        "no last chunk",
        # Lengths that http.client passes over.
        b"Content-Length: 9999, 9999",
        b"Transfer-Encoding: chunked, x",
    ],
)
def test_an_answer_whose_end_is_missing(how):
    """All of its JSON came, and not all that was announced, or may have been."""
    a = scraped("a")
    listed = ends(body_of(a), how)
    answer = found({**told(a), LIST: listed})
    assert (jobs(answer), answer.truncated) == ([("linux", ["a"])], True)
    asked = ends(json.dumps(series(a)).encode(), how)
    answer = found(prometheus([a], {QUERIES[0]: asked}))
    assert jobs(answer) == []


@pytest.mark.parametrize("how", ["last chunk", "connection's end"])
@pytest.mark.parametrize("after", [b"", b" \r\n\t "])
def test_an_answer_that_came_whole(how, after):
    a = scraped("a")
    asked = ends(json.dumps(series(a)).encode() + after, how)
    listed = ends(body_of(a) + after, how)
    answer = found({**prometheus([a], {QUERIES[0]: asked}), LIST: listed})
    assert (jobs(answer), answer.truncated) == ([("linux", ["a"])], False)


@pytest.mark.parametrize("after", [b"x", b"}", b" {}", b"\0", b"\xc2"])
def test_an_answer_followed_by_something(after):
    a = scraped("a")
    asked = page(json.dumps(series(a)).encode() + after)
    assert jobs(found(prometheus([a], {QUERIES[0]: asked}))) == []
    listed = page(body_of(a) + after)
    assert refusal({**told(a), LIST: listed}) == {"error": "not_prometheus"}


def test_a_list_too_large(monkeypatch):
    targets = [scraped(f"h{n}") for n in range(20)]
    size = len(body_of(*targets[:5]))
    monkeypatch.setattr(reading, "MAX_LIST_BYTES", size)
    answer = found(told(*targets))
    assert answer.truncated is True
    assert 3 <= answer.counts["active"] <= 5
    assert answer.counts["found"] == answer.counts["active"]
    monkeypatch.setattr(reading, "MAX_LIST_BYTES", 100)
    assert refusal(told(*targets)) == {"error": "too_large"}


def test_a_list_of_too_many_targets(monkeypatch):
    monkeypatch.setattr(reading, "MAX_TARGETS", 2)
    whole = found(told(scraped("a"), scraped("b")))
    assert (whole.truncated, whole.counts["active"]) == (False, 2)
    cut = found(told(scraped("a"), scraped("b"), scraped("c")))
    assert (cut.truncated, cut.counts["active"]) == (True, 2)


@pytest.mark.parametrize(
    "between", [b'],"activeTargets":[', b']},"data":{"activeTargets":[']
)
@pytest.mark.parametrize(
    "most, active, cut", [(3, 3, False), (2, 2, True), (1, 1, True)]
)
def test_the_most_targets_are_those_of_the_whole_answer(
    monkeypatch, between, most, active, cut
):
    """However many lists it holds."""
    monkeypatch.setattr(reading, "MAX_TARGETS", most)
    a, b, c = (json.dumps(scraped(host)).encode() for host in "abc")
    lists = a + b"," + b + between + c
    if most == 1:
        lists = a + between + b + between + c
    body = b'{"status":"success","data":{"activeTargets":[' + lists + b"]}}"
    answer = found({**prometheus([]), LIST: ok(body)})
    assert (answer.counts["active"], answer.truncated) == (active, cut)


@pytest.mark.parametrize(
    "parts",
    [
        lambda begun, last: [begun + last + b","],
        lambda begun, last: [begun + last, b","],
        lambda begun, last: [begun + last[:200], last[200:], b","],
        lambda begun, last: [begun, last[:-1], last[-1:], b" ", b","],
    ],
)
def test_nothing_is_waited_for_past_the_most_targets(monkeypatch, parts):
    """The next one is not there, and would not come before the deadline."""
    monkeypatch.setattr(reading, "MAX_TARGETS", 2)
    a, b, c = (json.dumps(scraped(host)).encode() for host in "abc")
    begun = b'{"status":"success","data":{"activeTargets":[' + a + b","
    seen = []

    def pieces(*_args):
        yield from parts(begun, b)
        seen.append("more")
        yield c + b"]}}"

    monkeypatch.setattr(reading, "_pieces", pieces)
    answer = SimpleNamespace(status=200, chunked=True, length=None)
    monkeypatch.setattr(reading, "end_unread", lambda response: False)
    targets = reading._read_list(answer, time.monotonic() + 60)
    assert (targets.active, targets.cut, seen) == (2, True, [])


def test_a_last_target_in_small_pieces_is_tried_a_few_times(monkeypatch):
    """Tried at each piece, a long one would be read thousands of times."""
    monkeypatch.setattr(reading, "MAX_TARGETS", 1)
    body = body_of(scraped("a", lastError="x" * 20_000), scraped("b"))
    pieces = (body[at : at + 10] for at in range(0, len(body), 10))
    monkeypatch.setattr(reading, "_pieces", lambda *_args: pieces)
    monkeypatch.setattr(reading, "end_unread", lambda response: False)
    decode, tries = reading._Json._decoder.raw_decode, []

    def counted(*args):
        tries.append(args[1])
        return decode(*args)

    decoder = SimpleNamespace(raw_decode=counted)
    monkeypatch.setattr(reading._Json, "_decoder", decoder)
    answer = SimpleNamespace(status=200, chunked=True, length=None)
    targets = reading._read_list(answer, time.monotonic() + 60)
    assert (targets.active, targets.cut) == (1, True)
    assert len(tries) < 200


def test_one_machine_in_two_spellings_counts_once():
    def one(host, **more):
        return {**scraped("a", **more), "scrapeUrl": f"http://{host}:9100/metrics"}

    for first, second in (("[fd00::7]", "[FD00:0::7]"), ("web-01", "Web-01")):
        for health in ("up", "down"):
            answer = found(told(one(first), one(second, health=health)))
            assert (answer.counts["found"], answer.unanswered) == (1, [])


def test_a_target_too_large(monkeypatch):
    monkeypatch.setattr(reading, "MAX_ITEM", 1000)
    large = scraped("b", lastError="x" * 300_000)
    answer = found(told(scraped("a"), large, scraped("c")))
    assert (answer.truncated, jobs(answer)) == (True, [("linux", ["a"])])
    assert refusal(told(large)) == {"error": "too_large"}


def test_a_number_is_read_whole_wherever_it_is_cut():
    numbers = [1.25, -0.5, 1e5, 1.5e-7, 12]
    text = b"[1.25,-0.5,1E+5,1.5e-7 ,12]"
    for at in range(1, len(text)):
        pieces = iter([text[:at], text[at:]])
        read = reading._Json(pieces, True, time.monotonic() + 9).items()
        assert list(read) == numbers
    for wrong in (b"[1.]", b"[1e]", b"[1.x]", b"1."):
        with pytest.raises(reading._NotPrometheus):
            list(reading._Json(iter([wrong]), True, time.monotonic() + 9).items())


def test_a_number_that_ends_the_text():
    text = reading._Json(iter([b"1", b"2"]), True, time.monotonic() + 9)
    assert text.value() == 12
    assert text.end() is None


@pytest.mark.parametrize("size", [b"-" + b"f" * 40, b"x"])
def test_a_chunk_of_no_size(size):
    def answer(connection):
        connection.sendall(HEAD + b"Transfer-Encoding: chunked\r\n\r\n")
        connection.sendall(size + b"\r\n{}\r\n")

    a = scraped("a")
    assert refusal({LIST: answer}) == {"error": "refused"}
    got = found({**told(a), QUERIES[1]: answer, METADATA[0]: answer})
    assert jobs(got) == [("linux", ["a"])]


@pytest.mark.parametrize("whole", [True, False])
def test_nothing_of_a_lookup_stays_in_memory(monkeypatch, whole):
    kept = []

    class Targets(reading._Targets):
        def __init__(self):
            super().__init__()
            kept.append(weakref.ref(self))

    monkeypatch.setattr(reading, "_Targets", Targets)
    a = scraped("a")
    answers = told(a)
    if not whole:
        answers[QUERIES[1]] = ends(json.dumps(series(a)).encode(), "length")
    gc.disable()
    try:
        found(answers)
        # Its threads may still be ending.
        end = time.monotonic() + 5
        while kept[0]() is not None and time.monotonic() < end:
            time.sleep(0.01)
        assert kept[0]() is None
    finally:
        gc.enable()


@pytest.mark.parametrize("size", [7, 64, 100_000])
def test_an_item_is_measured_the_same_whatever_the_pieces(monkeypatch, size):
    monkeypatch.setattr(reading, "MAX_ITEM", 1000)

    def read(length):
        text = json.dumps(["x" * (length - 2), 1]).encode()
        pieces = (text[at : at + size] for at in range(0, len(text), size))
        return list(reading._Json(pieces, True, time.monotonic() + 9).items())

    assert len(read(1000)) == 2
    with pytest.raises(reading._Stopped) as raised:
        read(1001)
    assert raised.value.error == "too_large"


def test_an_item_that_does_not_end_is_not_kept(monkeypatch):
    monkeypatch.setattr(reading, "MAX_ITEM", 1000)
    brought = []

    def pieces():
        for piece in [b'["'] + [b"x" * 100] * 100:
            brought.append(piece)
            yield piece

    with pytest.raises(reading._Stopped) as raised:
        list(reading._Json(pieces(), True, time.monotonic() + 9).items())
    assert raised.value.error == "too_large"
    assert len(brought) < 15


def test_more_bytes_than_the_connection_may_bring(monkeypatch):
    """What frames the chunks is counted too."""
    monkeypatch.setattr(reading, "MAX_FRAME_BYTES", 0)
    monkeypatch.setattr(reading, "MAX_LIST_BYTES", 20_000)
    body = body_of(*(scraped(f"h{n}") for n in range(50)))

    def answer(connection):
        connection.sendall(HEAD + b"Transfer-Encoding: chunked\r\n\r\n")
        connection.sendall(b"".join(b"1\r\n%c\r\n" % one for one in body))

    got = found({**prometheus([]), LIST: answer})
    assert got.truncated is True
    assert 1 <= got.counts["active"] < 50


# --- What the list's answer says -----------------------------------------------


@pytest.mark.parametrize(
    "answer, expected",
    [
        (ok(b"", status=401), {"error": "auth_failed", "http_status": 401}),
        (ok(b"", status=403), {"error": "list_closed", "http_status": 403}),
        (ok(b"", status=404), {"error": "not_prometheus", "http_status": 404}),
        (ok(b"", status=500), {"error": "http_error", "http_status": 500}),
        (ok(b"", status=206), {"error": "http_error", "http_status": 206}),
        (b"SSH-2.0-OpenSSH_9.6\r\n", {"error": "not_prometheus"}),
        (b"", {"error": "refused"}),
        pytest.param(
            HEAD + b"X: " + b"x" * 70_000, {"error": "not_prometheus"}, id="long header"
        ),
    ],
)
def test_why_there_is_no_list(answer, expected):
    assert refusal({LIST: answer}) == expected


def test_a_redirect_is_not_followed():
    with ExporterServer(b"") as other:
        there = f"Location: http://127.0.0.1:{other.port}/"
        assert refusal(ok(b"", there, status=302)) == {
            "error": "http_error",
            "http_status": 302,
        }
        assert other.connections == 0


def test_nothing_listens():
    with ExporterServer(b"") as server:
        pass
    with pytest.raises(NoList) as raised:
        ask(server)
    assert raised.value.answer == {"outcome": "failed", "error": "refused"}


# --- The questions that fail ------------------------------------------------------


@pytest.mark.parametrize(
    "answer",
    [
        REFUSED,
        ok(b"", "Location: /", status=302),
        ok(b"<html>"),
        ok(b'{"status":"success","data":[{"target":{}}, {}]}'),
        ok(b'{"status":"success","data":{"result":[{"metric":{}}, 1]}}'),
        HEAD + b"Content-Length: 1000\r\n\r\n" + b'{"status":"success"',
        b"",
        lambda connection: reset(connection),
    ],
)
def test_a_question_refused_never_fails_the_lookup(answer):
    asked = dict.fromkeys([*QUERIES, *METADATA, "/metrics"], answer)
    got = found(prometheus([scraped("a")], asked))
    assert (got.told_by, got.product, jobs(got)) == (None, None, [("linux", ["a"])])


def test_an_answer_too_large_is_refused_whole(monkeypatch):
    monkeypatch.setattr(reading, "MAX_ANSWER_BYTES", 2000)
    one = scraped("a", port=1)
    large = {QUERIES[0]: page(series(*[one] * 100)), METADATA[0]: page(items(one))}
    large[QUERIES[1]] = REFUSED
    got = found(prometheus([one], large))
    assert (got.told_by, jobs(got)) == ("metadata", [("linux", ["a"])])


# --- Time -----------------------------------------------------------------------


def silence(connection):
    connection.recv(1)


def slowly(body):
    def answer(connection):
        connection.sendall(HEAD + b"\r\n")
        for at in range(len(body)):
            connection.sendall(body[at : at + 1])
            time.sleep(0.05)

    return answer


def test_a_list_that_trickles_ends_on_time():
    # A whole target came: the time is over all the same.
    started = time.monotonic()
    body = body_of(scraped("a"))
    late = slowly(body[-10:])

    def answer(connection):
        connection.sendall(HEAD + b"\r\n" + body[:-10])
        time.sleep(0.8)
        late(connection)

    assert refusal({LIST: answer}, timeout=1) == {"error": "timeout"}
    assert time.monotonic() - started < 4


@pytest.mark.parametrize("path", QUERIES + METADATA)
def test_a_question_not_ended_in_time_fails_the_lookup(path):
    asked = {path: silence}
    assert refusal(prometheus([scraped("a")], asked), timeout=1) == {"error": "timeout"}


def test_a_question_that_ends_late_is_no_refusal():
    """Its thread can say so before the lookup stops waiting for it."""

    def late(*_args):
        raise reading.Failed(reading.TIMEOUT)

    assert reading._answer(late, "", None) is None


def test_an_answer_read_past_the_deadline_does_not_count(monkeypatch):
    """Each in turn here, so that nothing else ends the wait."""

    def none(_thread):
        raise RuntimeError

    monkeypatch.setattr(threading.Thread, "start", none)
    deadline = time.monotonic() + 0.2

    def late():
        while time.monotonic() <= deadline:
            time.sleep(0.02)
        return "late"

    assert reading._side_by_side([lambda: "in time", late], deadline) == [
        "in time",
        None,
    ]


def test_a_list_already_here_that_takes_too_long(monkeypatch):
    add = reading._Targets.add
    added = []

    def slow(targets, item):
        time.sleep(0.3)
        added.append(item)
        add(targets, item)

    monkeypatch.setattr(reading._Targets, "add", slow)
    many = told(*(scraped(f"h{n}") for n in range(8)))
    assert refusal(many, timeout=1) == {"error": "timeout"}
    # It ended there, not after the last one.
    assert len(added) < 8


def test_the_product_never_fails_it():
    got = found(prometheus([scraped("a")], {"/metrics": silence}), timeout=1)
    assert (got.told_by, got.product) == ("query", None)


def test_a_thread_still_busy_at_the_deadline_is_not_waited_for(monkeypatch):
    held = threading.Event()
    monkeypatch.setattr(
        reading, "_read_product", lambda _response, _deadline: held.wait(20)
    )
    started = time.monotonic()
    got = found({**prometheus([]), "/metrics": page(b"")}, timeout=1)
    held.set()
    assert got.product is None
    assert time.monotonic() - started < 5


# --- This machine's trouble --------------------------------------------------------


def test_without_a_thread_the_questions_go_in_turn(monkeypatch):
    with ExporterServer(told(scraped("a"))) as server:

        class NoThread:
            def __init__(self, **_options):
                pass

            def start(self):
                raise RuntimeError("can't start new thread")

        shared = SimpleNamespace(Thread=NoThread)
        monkeypatch.setattr(reading, "threading", shared)
        assert jobs(ask(server)) == [("linux", ["a"])]


@pytest.mark.parametrize("path, fails", [(QUERIES[0], True), ("/metrics", False)])
def test_a_trouble_of_ours_is_not_said_of_prometheus(monkeypatch, path, fails):
    sent = reading.send

    def send(sock, target, asked):
        if "/metrics" in asked if path == "/metrics" else "uname_info%5B" in asked:
            raise OSError(errno.EMFILE, "Too many open files")
        return sent(sock, target, asked)

    monkeypatch.setattr(reading, "send", send)
    if fails:
        with pytest.raises(OSError, match="Too many"):
            found(prometheus([]))
    else:
        assert found(prometheus([])).product is None


# --- The sign-in and the certificate --------------------------------------------------


@pytest.fixture(scope="module")
def cert(tmp_path_factory):
    path = tmp_path_factory.mktemp("tls") / "server.pem"
    return path, certificate(path, "prometheus.lan")


def test_the_sign_in_goes_with_every_question(cert, monkeypatch):
    monkeypatch.setattr(node_exporter_read.certifi, "where", lambda: str(cert[0]))
    with ExporterServer(told(scraped("a")), cert[0]) as server:
        signed = {"username": "u", "password": "p"}
        got = ask(server, scheme="https", basic_auth=signed)
        assert len(server.requests) == 6
        for request in server.requests:
            assert "authorization: Basic dTpw\r\n" in request
            assert f"Host: prometheus.lan:{server.port}\r\n" in request
        assert set(server.names) == {"prometheus.lan"}
    assert jobs(got) == [("linux", ["a"])]


@pytest.mark.parametrize("pinned", [False, True])
def test_a_certificate_that_is_not_accepted(cert, pinned):
    presented = node_exporter_read._sha256(cert[1]).hex()
    changes = {"fingerprint": "ab" * 32} if pinned else {}
    with ExporterServer(prometheus([]), cert[0]) as server:
        with pytest.raises(NoList) as raised:
            ask(server, scheme="https", header={"name": "x", "value": "v"}, **changes)
        assert server.requests == []
    assert raised.value.answer == {
        "outcome": "failed",
        "error": "tls_error",
        "presented_fingerprint": presented,
    }


def test_a_pinned_certificate(cert):
    # As the server writes it: lower case, with colons.
    pin = node_exporter_read._sha256(cert[1]).hex(":")
    with ExporterServer(told(scraped("a")), cert[0]) as server:
        got = ask(server, scheme="https", fingerprint=pin)
        assert len(server.requests) == 6
    assert jobs(got) == [("linux", ["a"])]


def test_a_certificate_nobody_presented():
    assert NoList("tls_error").answer["presented_fingerprint"] is None
