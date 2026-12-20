"""Tests for payload_json.encode, the encoder of every payload sent (#447)."""

import json
from unittest.mock import patch

import pytest

import fivenines_agent.payload_json as payload_json
from fivenines_agent.payload_json import encode

INF = float("inf")
NAN = float("nan")


def _strict(raw):
    """json.loads as the server's strict parser reads: Infinity, -Infinity
    and NaN are not JSON."""

    def refuse(token):
        raise AssertionError(f"not JSON: {token}")

    return json.loads(raw.decode("utf-8"), parse_constant=refuse)


@pytest.fixture(autouse=True)
def _fresh_log_state():
    payload_json._logged_sets.clear()
    yield
    payload_json._logged_sets.clear()


def test_a_finite_payload_encodes_as_json_dumps_does():
    data = {"a": 1, "b": [1.5, "x", None, True], "c": {"d": (1, 2)}, 3: -0.0}
    with patch.object(payload_json, "log") as mock_log:
        assert encode(data) == json.dumps(data).encode("utf-8")
    mock_log.assert_not_called()


def test_each_non_finite_float_is_sent_as_null_and_nothing_else_changes():
    # Value: protects=one non-finite value goes unknown, every other reading is sent as read; fails_when=the encoder writes Infinity/NaN, drops the payload, or nulls more than the bad value; why_new=first test of the encoder; seam=none; no_claim=which collector produced it
    data = {
        "cpu": {"percent": 12.5, "steal": NAN},
        "caddy": {"upstreams": [{"fails": INF, "num_requests": 3}, {"fails": 0}]},
        "load": (-INF, 0.5),
        "big": 10**30,
        "flag": False,
    }
    with patch.object(payload_json, "log"):
        sent = _strict(encode(data))
    assert sent == {
        "cpu": {"percent": 12.5, "steal": None},
        "caddy": {"upstreams": [{"fails": None, "num_requests": 3}, {"fails": 0}]},
        "load": [None, 0.5],
        "big": 10**30,
        "flag": False,
    }


def test_the_payload_handed_in_is_left_as_it_is():
    """A collector's cache (the PBS block, MongoDB's storage) can be part of
    the payload: the encoder copies, it never writes into it."""
    inner = {"x": INF}
    data = {"pbs": inner, "list": [NAN]}
    with patch.object(payload_json, "log"):
        encode(data)
    assert inner["x"] == INF
    assert data["list"][0] != data["list"][0]  # still nan


def test_a_non_finite_payload_itself_is_null():
    with patch.object(payload_json, "log") as mock_log:
        assert encode(NAN) == b"null"
    assert "(the whole payload)" in mock_log.call_args[0][0]


def test_a_non_finite_key_is_refused_like_any_value_json_cannot_encode():
    """No key stands for a non-finite one: the caller drops the payload
    with its error line, as for any value json cannot encode."""
    with patch.object(payload_json, "log") as mock_log:
        with pytest.raises(ValueError):
            encode({INF: 1, "x": NAN})
        with pytest.raises(TypeError):
            encode({"x": NAN, "y": object()})
    mock_log.assert_not_called()  # nothing was sent
    with patch.object(payload_json, "log") as mock_log:
        with pytest.raises(ValueError, match="Out of range"):
            encode({NAN: 1})
        # An int json refuses (over 4300 digits) is refused as before.
        with pytest.raises(ValueError, match="digits"):
            encode(10**5000)
    mock_log.assert_not_called()


def test_a_circular_reference_is_still_refused():
    data = {"x": 1}
    data["self"] = data
    with pytest.raises(ValueError, match="Circular"):
        encode(data)
    loop = [1]
    loop.append(loop)
    with pytest.raises(ValueError, match="Circular"):
        encode(loop)


def test_a_circular_reference_beside_a_non_finite_value_is_refused():
    data = {"x": NAN}
    data["self"] = data
    looped = [INF]
    looped.append(looped)
    with patch.object(payload_json, "log"):
        with pytest.raises(ValueError, match="Circular"):
            encode(data)
        with pytest.raises(ValueError, match="Circular"):
            encode({"l": looped})


def test_a_value_json_cannot_encode_still_raises_type_error():
    with pytest.raises(TypeError):
        encode({"x": object(), "y": NAN})


def test_the_paths_are_logged_at_error_once_per_set_then_at_debug():
    # Value: protects=a value that stays non-finite is said once, not every tick at error; fails_when=the line is logged at error every tick, or a new set of paths is not said; why_new=first test of the log; seam=log; no_claim=the wording
    with patch.object(payload_json, "log") as mock_log:
        encode({"b": [{"c": NAN}, {"c": INF}], "a": INF}, "metrics payload")
        encode({"b": [{"c": INF}], "a": NAN}, "metrics payload")
        encode({"a": NAN}, "metrics payload")
        encode({"a": NAN}, "/logs payload")
    messages = [(c.args[0], c.args[1]) for c in mock_log.call_args_list]
    assert messages == [
        (
            "Non-finite number(s) in the metrics payload sent as null: "
            "3 value(s) at a, b/[]/c",
            "error",
        ),
        (
            "Non-finite number(s) in the metrics payload sent as null: "
            "2 value(s) at a, b/[]/c",
            "debug",
        ),
        (
            "Non-finite number(s) in the metrics payload sent as null: "
            "1 value(s) at a",
            "error",
        ),
        (
            "Non-finite number(s) in the /logs payload sent as null: "
            "1 value(s) at a",
            "error",
        ),
    ]


def test_a_key_is_named_only_when_it_is_a_plain_word():
    """A key can be a unit, container, queue or database name another
    account chose: one that is not a plain word is written `*`, so neither a
    forged line nor a credential reaches the journal, whatever redact()
    would have made of it (cut, it once showed a password)."""
    # Value: protects=no string another account chose reaches the log beyond a plain word; fails_when=a key outside SAFE_SEGMENT is named, or one past 64 characters; why_new=first test of what a path shows; seam=log; no_claim=redact()'s own rules
    data = {f"unit{i:02d}.service": NAN for i in range(15)}
    data["evil\nforged line \u00e9"] = INF
    data["x " * 89 + "postgres://user:abcdef@db"] = INF
    data["x" * 200 + " postgres://" + "u" * 36 + ":abcdef@db"] = INF
    data["password=hunter2xyz"] = NAN
    data["k" * 65] = NAN
    data[7] = NAN
    data[None] = {"ok-name_1.2": [INF]}
    with patch.object(payload_json, "log") as mock_log:
        encode(data)
    line = mock_log.call_args[0][0]
    assert "\n" not in line
    for word in ("abcdef", "hunter2xyz", "evil", "postgres", "k" * 65):
        assert word not in line
    assert line.endswith(
        "22 value(s) at *, 7, None/ok-name_1.2/[], unit00.service, "
        "unit01.service, unit02.service, unit03.service, unit04.service, "
        "unit05.service, unit06.service and 8 more"
    )


def test_a_long_path_is_cut_and_shares_its_prefix():
    """A path is a tuple of its keys: a deep or wide payload under one long
    key does not copy it per value (the review measured ~48 MiB for 68 KB
    of output when it did)."""
    data = leaf = {}
    for _ in range(50):
        leaf["word." * 12] = {}
        leaf = leaf["word." * 12]
    leaf.update({str(i): NAN for i in range(256)})
    with patch.object(payload_json, "log") as mock_log:
        encode(data)
    line = mock_log.call_args[0][0]
    named = line.split(" at ", 1)[1].split(", ")[0]
    assert named == "/".join(["word." * 12] * 4)[: payload_json.MAX_PATH_CHARS]
    assert "256 value(s)" in line


def test_alternating_sets_are_each_said_once_and_a_forgotten_one_again(
    monkeypatch,
):
    # Value: protects=two values going non-finite in turn are not logged at error every tick; fails_when=only the last set is remembered, or sets differing past the shown paths share one entry; why_new=the first log test repeats one set; seam=log; no_claim=which sets a host produces
    monkeypatch.setattr(payload_json, "REMEMBERED_SETS", 2)
    many = {f"k{i:02d}": NAN for i in range(12)}
    other = dict(many)
    other["k11"] = 1.0
    other["k12"] = NAN  # same first ten paths, same count, another set
    with patch.object(payload_json, "log") as mock_log:
        for data in ({"a": NAN}, {"b": NAN}, {"a": NAN}, {"b": NAN}, many, other):
            encode(data)
        encode({"a": NAN})  # forgotten: two sets were said since
    levels = [c.args[1] for c in mock_log.call_args_list]
    assert levels == ["error", "error", "debug", "debug", "error", "error", "error"]


def test_paths_that_only_read_alike_are_told_apart(monkeypatch):
    """A dotted key and nested keys are two paths (`/` joins keys), and two
    sets past MAX_TRACKED_PATHS that differ in a path not kept are two
    sets."""
    monkeypatch.setattr(payload_json, "MAX_TRACKED_PATHS", 3)
    common = {str(i): NAN for i in range(3)}
    with patch.object(payload_json, "log") as mock_log:
        encode({"a.b": NAN})
        encode({"a": {"b": NAN}})
        encode({**common, "x": NAN})
        encode({**common, "y": NAN})
        encode({**common, "y": NAN})
    levels = [c.args[1] for c in mock_log.call_args_list]
    assert levels == ["error", "error", "error", "error", "debug"]
    assert mock_log.call_args_list[1].args[0].endswith("at a/b")


def test_the_paths_kept_are_bounded_and_the_count_goes_on(monkeypatch):
    monkeypatch.setattr(payload_json, "MAX_TRACKED_PATHS", 3)
    monkeypatch.setattr(payload_json, "MAX_LOGGED_PATHS", 2)
    data = {"a": NAN, "b": [NAN, NAN], "c": NAN, "d": NAN, "e": INF}
    with patch.object(payload_json, "log") as mock_log:
        assert _strict(encode(data)) == {
            "a": None,
            "b": [None, None],
            "c": None,
            "d": None,
            "e": None,
        }
    assert mock_log.call_args[0][0].endswith("6 value(s) at a, b/[] and 1+ more")


def test_a_payload_as_deep_as_json_takes_is_still_sent():
    """The walk is iterative: a recursive one took more of the recursion
    limit per level than json's encoder and raised RecursionError, which no
    caller catches (the agent loop would have exited)."""
    # Value: protects=a deep payload json encodes is not turned into an agent exit by one nan; fails_when=the walk recurses per level; why_new=no other test nests deeper than three levels; seam=none; no_claim=the interpreter's exact limit
    data = leaf = {}
    for _ in range(700):
        leaf["n"] = {}
        leaf = leaf["n"]
    leaf["v"] = NAN
    json.dumps(data)  # json itself takes it
    with patch.object(payload_json, "log"):
        raw = encode(data)
    assert raw.endswith(b'{"v": null}' + b"}" * 700)
