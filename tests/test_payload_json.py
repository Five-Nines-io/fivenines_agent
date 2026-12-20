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
    payload_json._last_logged.clear()
    yield
    payload_json._last_logged.clear()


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
            "3 value(s) at a, b[].c",
            "error",
        ),
        (
            "Non-finite number(s) in the metrics payload sent as null: "
            "2 value(s) at a, b[].c",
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


def test_the_logged_paths_are_bounded_and_made_safe():
    """A key can be a unit or container name another account chose: each
    path is cut, escaped and redacted, and only the first ones are named."""
    data = {f"unit{i:02d}": NAN for i in range(15)}
    data["evil\nforged line \u00e9"] = INF
    data["abc " * 100] = INF
    data[7] = NAN
    with patch.object(payload_json, "log") as mock_log:
        encode(data)
    line = mock_log.call_args[0][0]
    assert "\n" not in line
    assert line.isascii()
    assert "18 value(s)" in line
    assert "and 8 more" in line
    # repr() names a key that is not a string; sorted, it comes first.
    assert line.split(" at ", 1)[1].startswith("7, ")
    assert "evil forged line \\xe9" in line
    assert ", " + "abc " * 50 + "," in line  # cut at MAX_PATH_CHARS
