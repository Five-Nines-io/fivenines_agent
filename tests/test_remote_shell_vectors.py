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


def machine_of(case):
    """The machine of the vectors, with what is different in this one."""
    said = {**VECTORS["request"]["machine"], **case.get("machine", {})}
    return {
        **reference.MACHINE,
        "hello": said["hello"].encode(),
        "keys": {
            bytes.fromhex(k["key"]): {"user": k["user"], "sudo": k["sudo"]}
            for k in said["keys"]
        },
    }


@pytest.mark.parametrize("case", named(VECTORS["request"]["accepted"]))
def test_request_accepted(case):
    message = bytes.fromhex(case["message"])
    assert reference.request_problems(message, machine_of(case)) == []


@pytest.mark.parametrize("case", named(VECTORS["request"]["refused"]))
def test_request_refused_for_one_reason(case):
    message = bytes.fromhex(case["message"])
    problems = reference.request_problems(message, machine_of(case))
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


def test_the_order_of_the_frames():
    orders = {case["name"]: case for case in VECTORS["frames"]["order"]}
    for case in orders.values():
        assert reference.over_at(case["from"], case["kinds"]) == case["over_at"]
    assert orders["the page starts with its size"]["over_at"] is None
    assert orders["the page types first"]["over_at"] == 0


def test_the_messages():
    for case in VECTORS["messages"]:
        message = bytes.fromhex(case["message"]) + bytes(case["zeros_after"])
        said = reference.read_message(case["from"], case["when"], message)
        assert (len(message), said) == (case["size"], case["is"]), case["name"]


def test_the_windows():
    for case in VECTORS["window"]:
        window = reference.Window(case["from"], case["acknowledged"])
        for step in case["steps"]:
            then = window.step(step["at"], step["event"], step["n"])
            assert then == step["then"], case["name"]


def test_what_waits_for_the_terminal():
    for case in VECTORS["typing"]:
        typing = reference.Typing()
        for step in case["steps"]:
            then = typing.step(step["event"], step["n"], step.get("number", 0))
            assert then == step["then"], case["name"]


def test_what_waits_to_be_stored():
    for case in VECTORS["kept"]:
        kept = reference.Kept()
        for step in case["steps"]:
            then = kept.step(step["at"], step["event"], step["n"])
            assert then == step["then"], case["name"]


def test_the_start_of_the_terminal():
    for case in VECTORS["start"]:
        start = reference.Start()
        for step in case["steps"]:
            assert start.step(step["at"], step["event"]) == step["then"], case["name"]


def test_nothing_happens_after_the_end():
    for section in ("window", "typing", "kept", "start"):
        for case in VECTORS[section]:
            ends = ["over" in step["then"] for step in case["steps"]]
            assert True not in ends[:-1], case["name"]


def test_the_transport():
    for case in VECTORS["transport"]:
        side = reference.Transport()
        for step in case["steps"]:
            assert side.step(step["event"], step.get("n", 0)) == step["then"]


@pytest.mark.parametrize("case", named(VECTORS["authorized_keys"]))
def test_the_authorized_keys(case):
    keys, logged = reference.authorized_keys(case["text"].encode())
    listed = [{"key": k.hex(), "label": label} for k, label in keys]
    assert listed == case.get("keys", listed)
    assert (len(keys), logged) == (case["used"], case["logged_lines"])


def test_a_line_that_is_not_utf_8_is_logged():
    assert reference.authorized_keys(b"\xff\n") == ([], [1])


def given(case):
    """The session and the fingerprint a reader is given."""
    machine = case["machine"]
    return case["session"], reference.un64u(machine, 32) if machine else None


@pytest.mark.parametrize("case", named(VECTORS["recording"]))
def test_recordings(case):
    said = reference.recording_verdict(case["text"].encode(), *given(case))
    assert said == (case["verdict"], case["proven_bytes"])


def test_long_lines():
    said = []
    for case in VECTORS["long_lines"]:
        text = case["before"] + "x" * case["times"] + case["after"]
        verdict, proven = reference.recording_verdict(text.encode(), *given(case))
        assert (verdict, proven) == (case["verdict"], case["proven_bytes"])
        said.append(verdict)
    assert said == ["whole", "changed", "cut"] + ["changed"] * 3


def test_many_signatures():
    said = []
    for case in VECTORS["many_signatures"]["cases"]:
        header = json.loads(case["before"])
        text = reference.Recording(reference.IDENTITY, header)
        assert text.text.decode() == case["before"]
        for _ in range(case["times"]):
            text.sign(0)
        if case["ended"]:
            text.sign(0, reference.LABEL_RECORDING_END)
        verdict, proven = reference.recording_verdict(text.text, *given(case))
        assert (verdict, proven) == (case["verdict"], case["proven_bytes"])
        said.append((verdict, len(text.text) - proven))
    # The one too many is not proven, all the others are.
    assert said == [("whole", 0), ("cut", 0), ("changed", 101)]


def test_a_text_that_nobody_signed_proves_nothing():
    lines = VECTORS["recording"][0]["text"].encode().splitlines(keepends=True)
    given_ = given(VECTORS["recording"][0])
    assert reference.recording_verdict(b"".join(lines[:3]), *given_) == ("cut", 0)


def test_only_its_first_byte_is_wrong_in_a_hybrid_point():
    for key in (reference.IDENTITY, reference.PASSKEY, reference.ONCE_KEY):
        other = reference.hybrid(reference.point(key))
        assert other[0] == 6 + other[64] % 2 and not reference.on_curve(other)
        assert reference.on_curve(b"\4" + other[1:])


def test_every_beginning_of_a_recording_is_a_cut_one():
    case = VECTORS["recording"][0]
    whole, proven = case["text"].encode(), 0
    assert case["verdict"] == "whole"
    for size in range(len(whole)):
        verdict, now = reference.recording_verdict(whole[:size], *given(case))
        assert verdict == "cut" and proven <= now <= size
        proven = now


def test_the_clock_counts_from_the_sending():
    for case in VECTORS["clock"]["machine"]:
        clock = reference.Clock()
        for step in case["steps"]:
            at = step["at"]
            if step["event"] == "keepalive":
                clock.keepalive(at, step["left"])
                used = True
            elif step["event"] == "alive":
                used = clock.alive(at, step["left"])
            else:
                used = clock.reads(at)
            assert used == step["used"], case["name"]
            if not used:
                assert step["ends_at"] <= at and step == case["steps"][-1]
                break
            assert clock.ends_at() == step["ends_at"]


@pytest.mark.parametrize("case", named(VECTORS["sealed"]["files"]))
def test_sealed_recordings(case):
    verdict, text, proven = reference.sealed_verdict(
        bytes.fromhex(case["file"]), reference.RECIPIENT, *given(case)
    )
    assert (verdict, proven) == (case["verdict"], case["proven_bytes"])
    assert reference.as_text(text).items() <= case.items()


def test_nothing_is_proven_without_the_machines_key():
    for case in VECTORS["recording"] + VECTORS["sealed"]["files"]:
        if case["machine"] is None:
            assert case["verdict"] != "whole" and case["proven_bytes"] == 0


def test_every_beginning_of_a_sealed_file_is_a_cut_one():
    case = VECTORS["sealed"]["files"][0]
    whole, text = bytes.fromhex(case["file"]), case["text"].encode()
    for size in range(len(whole)):
        verdict, read, proven = reference.sealed_verdict(
            whole[:size], reference.RECIPIENT, *given(case)
        )
        assert verdict == "cut" and text.startswith(read) and proven <= len(read), size


def test_every_byte_of_a_sealed_file_counts():
    case = VECTORS["sealed"]["files"][0]
    whole = bytes.fromhex(case["file"])
    for at in range(len(whole)):
        changed = whole[:at] + bytes([whole[at] ^ 1]) + whole[at + 1 :]
        for session, machine in (given(case), (case["session"], None)):
            verdict, _, _ = reference.sealed_verdict(
                changed, reference.RECIPIENT, session, machine
            )
            assert verdict in ("changed", "cut", "unknown_key"), at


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
