"""The vectors of docs/remote-shell-protocol.md are what the reference makes,
and each says what it claims: a good one passes, a bad one breaks ONE rule."""

import json
import os

import pytest
from cryptography.hazmat.primitives import hpke
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from tests import remote_shell_reference as reference

# What tests/remote_shell_reference.py writes.
FIXTURE = "tests/fixtures/remote_shell/protocol.json"
with open(reference.PATH, encoding="ascii") as f:
    TEXT = f.read()
VECTORS = json.loads(TEXT)
DOCUMENT = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..", "docs", "remote-shell-protocol.md"
)


def named(cases):
    return [pytest.param(case, id=case["name"]) for case in cases]


def test_the_file_is_what_the_reference_makes():
    root = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
    assert os.path.samefile(os.path.join(root, FIXTURE), reference.PATH)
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
        "empty",
    }
    assert "whole" not in verdicts.values()


def test_the_clock_counts_from_the_sending():
    for case in VECTORS["clock"]["machine"]:
        clock = reference.Clock()
        for step in case["steps"]:
            if step["event"] == "keepalive":
                clock.keepalive(step["at"], step["left"])
            elif not clock.alive(step["left"]):
                assert step["ends_at"] == step["at"]
                break
            assert clock.ends_at() == step["ends_at"]


@pytest.mark.parametrize("case", named(VECTORS["sealed"]["files"]))
def test_sealed_recordings(case):
    verdict, text, signed = reference.sealed_verdict(
        bytes.fromhex(case["file"]), reference.RECIPIENT
    )
    assert (verdict, text.decode(), signed) == (
        case["verdict"],
        case["text"],
        case["signed_bytes"],
    )


def test_every_beginning_of_a_sealed_file_is_a_cut_one():
    whole = bytes.fromhex(VECTORS["sealed"]["files"][0]["file"])
    for size in range(len(whole)):
        verdict, _ = reference.open_sealed(whole[:size], reference.RECIPIENT)
        assert verdict == "cut", size


def test_every_byte_of_a_sealed_file_counts():
    whole = bytes.fromhex(VECTORS["sealed"]["files"][0]["file"])
    for at in range(len(whole)):
        changed = whole[:at] + bytes([whole[at] ^ 1]) + whole[at + 1 :]
        verdict, _ = reference.open_sealed(changed, reference.RECIPIENT)
        assert verdict != "whole", at


@pytest.mark.parametrize("vector", VECTORS["hpke"])
def test_hpke_is_the_rfcs(vector):
    v = {k: x if isinstance(x, int) else bytes.fromhex(x) for k, x in vector.items()}
    to = ec.derive_private_key(int.from_bytes(v["skRm"], "big"), ec.SECP256R1())
    once = ec.derive_private_key(int.from_bytes(v["skEm"], "big"), ec.SECP256R1())
    assert reference.point(to) == v["pkRm"] and reference.point(once) == v["enc"]
    key, nonce = reference.hpke_base(
        (0x10, 1, v["aead_id"]),
        once.exchange(ec.ECDH(), to.public_key()),
        v["enc"],
        v["pkRm"],
        v["info"],
    )
    assert (key, nonce) == (v["key"], v["base_nonce"])
    assert AESGCM(key).encrypt(nonce, v["pt"], v["aad"]) == v["ct"]


def test_the_library_opens_our_sealed_key():
    whole = bytes.fromhex(VECTORS["sealed"]["files"][0]["file"])
    suite = hpke.Suite(hpke.KEM.P256, hpke.KDF.HKDF_SHA256, hpke.AEAD.AES_256_GCM)
    info = bytes.fromhex(VECTORS["sealed"]["info"])
    assert suite.decrypt(whole[64:177], reference.RECIPIENT, info).hex() == (
        VECTORS["sealed"]["recording_key"]
    )


def test_no_label_starts_another():
    labels = [getattr(reference, n) for n in dir(reference) if n.startswith("LABEL_")]
    assert len(labels) == 6
    for one in labels:
        assert one.endswith(b"\0") and one.count(b"\0") == 1
        assert [other for other in labels if other.startswith(one)] == [one]
