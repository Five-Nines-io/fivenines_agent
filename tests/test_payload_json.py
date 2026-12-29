"""Tests for payload_json.encode, the encoder of every payload sent (#447)."""

import contextlib
import json
import sys
import tracemalloc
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
        # An int json refuses (over its digit limit) is refused as before.
        limit = sys.get_int_max_str_digits()
        sys.set_int_max_str_digits(4300)
        try:
            with pytest.raises(ValueError, match="digits"):
                encode(10**5000)
        finally:
            sys.set_int_max_str_digits(limit)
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
    # Fake credentials, built so no scanner reads a real one here.
    data["x " * 89 + "postgres://user:" + "abcdef" + "@db"] = INF
    data["x" * 200 + " postgres://" + "u" * 36 + ":" + "abcdef" + "@db"] = INF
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


def test_a_path_is_cut_between_whole_keys():
    """Cut inside a key, a token there lost what redact() knows it by (a hex
    run under its 38 characters): a path is cut before the key that would
    not fit."""
    # Value: protects=log_safe reads every key it shows whole; fails_when=the shown path is cut by characters; why_new=the plain-word test has no long path; seam=log; no_claim=redact()'s own rules
    word = "a." * 28
    hex_run = "0123456789abcdef" * 3
    with patch.object(payload_json, "log") as mock_log:
        encode({word: {word: {word: {hex_run: NAN}}}})
    line = mock_log.call_args[0][0]
    assert line.endswith(f"at {word}/{word}/{word}/...")
    assert "0123456789" not in line


def test_long_or_deep_paths_cost_bounded_memory():
    """A long key is not copied per value, nor a deep prefix per level (the
    review measured ~48 MiB for 68 KB of output, then ~37 MB at depth
    3000). A payload deeper than json encodes is refused as a ValueError,
    never the RecursionError no caller catches."""
    # Value: protects=the fallback walk's memory stays bounded on the watchdog-bounded loop; fails_when=a path keeps its full prefix per value or per level; why_new=the other tests check what is shown, not what is kept; seam=tracemalloc; no_claim=an exact allocation figure
    wide = {"x" * 65536: {str(i): NAN for i in range(256)}}

    def nested(depth):
        value = 1
        for _ in range(depth):
            value = [value]
        return value

    # Python 3.11 refuses it, later ones encode it: walked either way.
    deep = nested(3000)
    try:
        json.dumps([0, deep])
        outcome = contextlib.nullcontext()
    except RecursionError:
        outcome = pytest.raises(ValueError, match="nested deeper")
    tracing = tracemalloc.is_tracing()  # python -X tracemalloc
    if not tracing:
        tracemalloc.start()
    try:
        base = tracemalloc.get_traced_memory()[0]
        tracemalloc.reset_peak()
        with patch.object(payload_json, "log"):
            encode(wide)
            with outcome:
                encode([NAN, deep])
        peak = tracemalloc.get_traced_memory()[1] - base
    finally:
        if not tracing:
            tracemalloc.stop()
    assert peak < 4 * 2**20
    # Deeper than json encodes on any of these versions.
    deep = nested(20000)
    with patch.object(payload_json, "log") as mock_log:
        with pytest.raises(ValueError, match="nested deeper"):
            encode([NAN, deep])
        # Without a non-finite value it is refused before any walk.
        mock_log.reset_mock()
        with pytest.raises(ValueError, match="nested deeper"):
            encode(deep)
        mock_log.assert_not_called()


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


def test_a_set_is_told_by_its_exact_keys_not_by_what_is_shown(monkeypatch):
    """Two sets a line shows alike (keys written `*`, paths cut, past the
    shown cap) are two sets; a dotted key and nested keys are shown apart
    too. Past MAX_PATH_DIGESTS a set is told by its walk order."""
    # Value: protects=a new set of non-finite values is said at error even when its line reads like an earlier one; fails_when=the set digest is taken over the shown paths; why_new=the alternation test uses plain keys only; seam=log; no_claim=which keys a host produces
    monkeypatch.setattr(payload_json, "MAX_TRACKED_PATHS", 3)
    long = "w." * 30
    common = {str(i): NAN for i in range(3)}
    with patch.object(payload_json, "log") as mock_log:
        encode({"a.b": NAN})
        encode({"a": {"b": NAN}})
        encode({"a/b": NAN})
        encode({"b/c": NAN})
        encode({long: {long: {long: {long: {"x": NAN}}}}})
        encode({long: {long: {long: {long: {"y": NAN}}}}})
        encode({**common, "x": NAN})
        encode({**common, "y": NAN})
        encode({**common, "y": NAN})
        monkeypatch.setattr(payload_json, "MAX_PATH_DIGESTS", 2)
        encode({"p": NAN, "q": NAN, "r": NAN})
        encode({"p": NAN, "q": NAN, "r": NAN})
        encode({"p": NAN, "r": NAN, "q": NAN})
    levels = [c.args[1] for c in mock_log.call_args_list]
    assert levels == ["error"] * 8 + ["debug", "error", "debug", "error"]
    assert mock_log.call_args_list[0].args[0].endswith("at a.b")
    assert mock_log.call_args_list[1].args[0].endswith("at a/b")
    assert mock_log.call_args_list[3].args[0].endswith("at *")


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
