"""The vectors of docs/remote-shell-protocol.md are what the reference makes,
and each says what it claims: a good one passes, a bad one breaks ONE rule."""

import json
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import remote_shell_reference as reference  # noqa: E402

with open(reference.PATH, encoding="ascii") as f:
    TEXT = f.read()
VECTORS = json.loads(TEXT)
DOCUMENT = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..", "docs", "remote-shell-protocol.md"
)


def named(cases):
    return [pytest.param(case, id=case["name"]) for case in cases]


def test_the_file_is_what_the_reference_makes():
    assert reference.text_of(reference.build()) == TEXT


@pytest.mark.parametrize("case", named(VECTORS["hello"]["accepted"]))
def test_hello_accepted(case):
    message = bytes.fromhex(case["message"])
    assert reference.hello_problems(message, VECTORS["hello"]["session"]) == []


@pytest.mark.parametrize("case", named(VECTORS["hello"]["refused"]))
def test_hello_refused_for_one_reason(case):
    message = bytes.fromhex(case["message"])
    problems = reference.hello_problems(message, VECTORS["hello"]["session"])
    assert problems == [case["why"]]


@pytest.mark.parametrize("case", named(VECTORS["request"]["accepted"]))
def test_request_accepted(case):
    message = bytes.fromhex(case["message"])
    assert reference.request_problems(message, reference.MACHINE) == []


@pytest.mark.parametrize("case", named(VECTORS["request"]["refused"]))
def test_request_refused_for_one_reason(case):
    message = bytes.fromhex(case["message"])
    problems = reference.request_problems(message, reference.MACHINE)
    assert problems == [case["refusal"]]


def test_every_refusal_of_a_request_has_a_vector_and_is_documented():
    words = {case["refusal"] for case in VECTORS["request"]["refused"]}
    with open(DOCUMENT, encoding="ascii") as f:
        text = f.read()
    table = text[text.index("| Word | When |") : text.index("**The other words.**")]
    rows = [line.split(" | ")[0] for line in table.splitlines()[2:] if line[:1] == "|"]
    assert {
        w for row in rows for w in row.strip("| ").replace("`", "").split(", ")
    } == (words)


def test_frames():
    keys = {
        who: bytes.fromhex(VECTORS["keys"][who + "_sends_with"])
        for who in ("page", "machine")
    }
    kinds = set()
    for case in VECTORS["frames"]["accepted"]:
        sealed = bytes.fromhex(case["message"])[9:]
        opened = reference.open_frame(
            keys[case["from"]], case["counter"], case["from"], sealed
        )
        assert opened == (case["kind"], bytes.fromhex(case["body"]))
        kinds.add((case["from"], case["kind"]))
    assert kinds == {(who, k) for who, all_ in reference.KINDS.items() for k in all_}
    for case in VECTORS["frames"]["refused"]:
        sealed = bytes.fromhex(case["message"])[9:]
        assert (
            reference.open_frame(
                keys[case["from"]], case["counter"], case["from"], sealed
            )
            is None
        ), case["name"]


def test_the_recordings_verdicts():
    verdicts = {case["name"]: case["verdict"] for case in VECTORS["recording"]}
    assert verdicts.pop("whole") == "whole"
    assert {name for name, verdict in verdicts.items() if verdict == "cut"} == {
        "its last line gone",
        "cut after the first signature",
        "cut inside a line",
        "nothing but its first line",
    }
    assert "whole" not in verdicts.values()


def test_no_label_starts_another():
    labels = [getattr(reference, n) for n in dir(reference) if n.startswith("LABEL_")]
    assert len(labels) == 5
    for one in labels:
        assert one.endswith(b"\0") and one.count(b"\0") == 1
        assert [other for other in labels if other.startswith(one)] == [one]
