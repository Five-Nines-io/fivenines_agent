"""Every vector of the protocol, through fivenines_agent/shell."""

import base64
import hashlib
import itertools
import struct

import pytest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from fivenines_agent.shell import forms, handshake, recording, webauthn
from fivenines_agent.shell.clock import Clock
from fivenines_agent.shell.forms import Fault
from fivenines_agent.shell.frames import MachineFrames, PageFrames, Seal, pad
from fivenines_agent.shell.sending import Sending
from fivenines_agent.shell.signing import sign
from fivenines_agent.shell.storage import Storage
from fivenines_agent.shell.transport import Transport
from fivenines_agent.shell.webauthn import Refused, Site
from tests import remote_shell_reference as reference
from tests.shell_page import KIND, Page, empty, open_session
from tests.test_remote_shell_vectors import VECTORS, named

SITE = Site(reference.RP_ID, reference.ORIGIN)


def key_of(name):
    private = VECTORS["test_keys"][name]["private"]
    return ec.derive_private_key(int(private, 16), forms.CURVE)


@pytest.mark.parametrize("case", named(VECTORS["key_lines"]))
def test_key_lines(case):
    if case["valid"]:
        assert forms.write_key_line(*forms.read_key_line(case["line"])) == case["line"]
    else:
        with pytest.raises(ValueError):
            forms.read_key_line(case["line"])


@pytest.mark.parametrize("case", named(VECTORS["authorized_keys"]))
def test_authorized_keys(case):
    keys, logged = forms.read_authorized_keys(case["text"].encode())
    listed = [{"key": k.hex(), "label": label} for k, label in keys]
    # The long case has no list: it is the first good lines of its text, one after the other.
    first = [line.split() for line in case["text"].splitlines()[: case["used"]]]
    assert listed == case.get("keys") or listed == [
        {"key": base64.b64decode(key[5:]).hex(), "label": label} for key, label in first
    ]
    assert (len(keys), logged) == (case["used"], case["logged_lines"])


def test_a_line_that_is_not_utf_8_is_logged():
    assert forms.read_authorized_keys(b"\xff\n") == ([], [1])


def test_codes():
    for case in VECTORS["codes"]["printed"]:
        point = bytes.fromhex(case["identity"])
        assert forms.machine_code(point, case["name"]) == case["code"]


# --- the hello and the request -----------------------------------------------


def offer(hello, keys):
    said = forms.strict_json(hello.encode())
    accounts = [
        handshake.Account(bytes.fromhex(k["key"]), k["user"], k["sudo"]) for k in keys
    ]
    return handshake.Offer(
        key_of("identity"),
        said["session"],
        said["name"],
        accounts,
        said["max_minutes"],
        said["idle_minutes"],
        SITE,
        once=key_of("once_key"),
        nonce=forms.from_base64url(said["nonce"]),
    )


def test_the_hello_is_the_vector():
    machine = VECTORS["request"]["machine"]
    message = offer(machine["hello"], machine["keys"]).message
    assert message.hex() in [c["message"] for c in VECTORS["hello"]["accepted"]]


def offer_of(case):
    said = {**VECTORS["request"]["machine"], **case.get("machine", {})}
    # A machine offers a hello with a key at least: here one was taken out later.
    made = offer(said["hello"], VECTORS["request"]["machine"]["keys"])
    left = {bytes.fromhex(k["key"]) for k in said["keys"]}
    return made, [a for a in made.accounts if a.point in left]


ACCEPTED = [c for c in VECTORS["request"]["accepted"] if "machine" not in c]


@pytest.mark.parametrize("case", named(ACCEPTED))
def test_request_accepted(case):
    made, accounts = offer_of(case)
    opened = made.answer(bytes.fromhex(case["message"]), accounts)
    assert opened.session == reference.SESSION
    if case is ACCEPTED[0]:
        keys = VECTORS["keys"]
        assert opened.key_from_page.hex() == keys["page_sends_with"]
        assert opened.key_to_page.hex() == keys["machine_sends_with"]
        assert (opened.name, opened.max_minutes, opened.idle_minutes) == (
            "web-1",
            60,
            15,
        )
        assert opened.account.user == "shell-seb" and not opened.account.sudo


def test_the_time_that_was_signed_is_the_one_that_counts():
    made, accounts = offer_of(ACCEPTED[0])
    assert made._hello["max_minutes"] == 60
    opened = made.answer(reference.build_request({"max_minutes": 5}), accounts)
    assert opened.max_minutes == 5


def test_each_hello_draws_its_own_key_and_nonce():
    accounts = [handshake.Account(reference.point(reference.PASSKEY), "shell-a", False)]
    made = [
        handshake.Offer(
            reference.IDENTITY, reference.SESSION, "web-1", accounts, 60, 15, SITE
        )
        for _ in range(2)
    ]
    texts = [forms.strict_json(one.message[65:]) for one in made]
    for drawn in ("nonce", "once_key"):
        assert texts[0].pop(drawn) != texts[1].pop(drawn)
    assert texts[0].pop("identity") == texts[1].pop("identity") and texts[0] == texts[1]


def test_a_request_of_version_1_when_the_machine_speaks_2(monkeypatch):
    case = VECTORS["request"]["accepted"][-1]
    monkeypatch.setattr(handshake, "VERSION", 2)
    made, accounts = offer_of(case)
    opened = made.answer(bytes.fromhex(case["message"]), accounts)
    assert opened.max_minutes == 60


@pytest.mark.parametrize("case", named(VECTORS["request"]["refused"]))
def test_request_refused(case):
    made, accounts = offer_of(case)
    with pytest.raises(Refused) as refused:
        made.answer(bytes.fromhex(case["message"]), accounts)
    assert refused.value.word == case["refusal"]
    message = handshake.refusal(refused.value.word)
    assert reference.read_message("machine", "answer", message)["type"] == "refusal"


# --- the frames ---------------------------------------------------------------


def test_frames():
    keys = {
        who: bytes.fromhex(VECTORS["keys"][who + "_sends_with"])
        for who in ("page", "machine")
    }
    kinds = {who: list(k) for who, k in reference.KINDS.items()}
    for case in VECTORS["frames"]["accepted"]:
        sealed = bytes.fromhex(case["message"])[9:]
        body, kind = bytes.fromhex(case["body"]), case["kind"]
        seal = Seal(keys[case["from"]])
        seal._counter = case["counter"] - 1
        code = reference.KINDS[case["from"]][kind]
        assert seal.seal(pad(code, body)) == sealed
        if case["from"] == "page":
            frames = PageFrames(keys["page"])
            frames._seal._counter = case["counter"] - 1
            frames._last = None if case["counter"] == 1 else KIND["resize"]
            assert frames.open(sealed) == (code, body)
        assert kind in kinds[case["from"]]


@pytest.mark.parametrize(
    "case", named([c for c in VECTORS["frames"]["refused"] if c["from"] == "page"])
)
def test_a_frame_refused(case):
    frames = PageFrames(bytes.fromhex(VECTORS["keys"]["page_sends_with"]))
    frames._seal._counter = case["counter"] - 1
    frames._last = KIND["resize"]
    for _ in range(2):  # once, and for all
        with pytest.raises(Fault):
            frames.open(bytes.fromhex(case["message"])[9:])


BODIES = {
    "typed": b"x",
    "answer": b"x",
    "resize": b"\0\1\0\1",
    "stay": b"",
    "alive": bytes(4),
    "close": b"",
}


def test_the_order_of_the_frames():
    for case in VECTORS["frames"]["order"]:
        if case["from"] == "page":
            frames, page = PageFrames(b"\1" * 32), Page()
            over_at = None
            for at, kind in enumerate(case["kinds"]):
                try:
                    frames.open(page.make(kind, BODIES[kind])[9:])
                except Fault:
                    over_at = at
                    break
        else:
            machine, over_at = MachineFrames(bytes(32)), None
            make = {
                "output": lambda m: m.output(b"x"),
                "keepalive": lambda m: m.keepalive(1, 1),
                "close": lambda m: m.close(1),
            }
            for at, kind in enumerate(case["kinds"]):
                try:
                    make[kind](machine)
                except ValueError:
                    over_at = at
                    break
        assert over_at == case["over_at"], case["name"]


# --- the messages, the transport, the windows ----------------------------------


def test_the_messages():
    for case in VECTORS["messages"]:
        message = bytes.fromhex(case["message"]) + bytes(case["zeros_after"])
        if (case["from"], case["when"]) == ("page", "session"):
            side, said = Transport(), case["is"] or {}
            if said.get("type") == "ack":
                side._sealed = side._left = said["number"]
            side.received = 2**64 - 1  # every frame was already seen
            if case["is"] is None:
                with pytest.raises(Fault):
                    side.read(message)
            else:
                assert side.read(message) == (None, [])
        elif case["from"] == "server":
            store = Storage()
            store.add(0.0, bytes(1000))
            if case["is"]:
                store.read(message)
                assert store._stored == case["is"]["bytes"]
            else:
                with pytest.raises(Fault):
                    store.read(message)


def test_an_ack_of_any_size_is_judged_not_raised():
    for number in (65_536, 2**32 + 7, 2**64 - 1):
        side = Transport()
        side.send(0.0, b"x")
        with pytest.raises(Fault):
            side.read(struct.pack(">BQ", reference.ACK, number))


@pytest.mark.parametrize("case", named(VECTORS["transport"]))
def test_the_transport(case):
    side = Transport()

    def numbers(messages):
        return [struct.unpack_from(">Q", m, 1)[0] for m in messages]

    for step in case["steps"]:
        event, n = step["event"], step.get("n", 0)
        if event == "send":
            left = numbers(side.send(0.0, b"x"))
            then = f"sends {side._sealed}" if left else f"keeps {side._sealed}"
            assert left in ([], [side._sealed])
        elif event == "resume":
            side.lost()
            side.release()
            then = f"sends ack {numbers([side.back()])[0]}"
        else:
            code = reference.FRAME if event == "frame" else reference.ACK
            first = side._starting
            message = struct.pack(">BQ", code, n) + b"x" * (event == "frame")
            try:
                sealed, again = side.read(message)
            except Fault:
                then = "over"
            else:
                rest = ",".join(map(str, numbers(again))) or "-"
                if event == "frame":
                    then = "ignores" if sealed is None else "delivers"
                elif first:
                    then = "sends again " + rest
                else:
                    then = f"forgets up to {n}"
        assert then == step["then"]


@pytest.mark.parametrize(
    "case", named([c for c in VECTORS["window"] if c["from"] == "machine"])
)
def test_the_window(case):
    side = Transport()
    side._sealed = side._left = case["acknowledged"]
    sending = Sending(MachineFrames(bytes(32)), side)
    sending._frames._last = 0x82  # the first frame was a keepalive
    for step in case["steps"]:
        now, event, n = step["at"], step["event"], step["n"]
        waited = sending.waits
        if now >= side.ends_at:
            left = sending.close(now, 5)
        elif event == "ack":
            side.read(struct.pack(">BQ", reference.ACK, n))
            left = sending.go_on(now)
        elif event == "output":
            left = sending.output(now, b"x" * n)
        elif event == "keepalive":
            left = sending.keepalive(now, 900, 3600)
        elif event == "close":
            left = sending.exited(now) if n == 1 else sending.close(now, n)
        else:
            left = []
        numbers = [str(struct.unpack_from(">Q", m, 1)[0]) for m in left]
        then = f"sends {','.join(numbers) or '-'}{', over' * sending.over}"
        if not left and event in ("output", "close") and (waited or sending.waits):
            then = "waits"
        assert then == step["then"], step


# --- what waits ------------------------------------------------------------------


@pytest.mark.parametrize("case", named(VECTORS["typing"]))
def test_the_typing_that_waits(case):
    session, page, now = open_session(), Page(), 1.0
    session._page_frames._last = KIND["resize"]
    for message in empty(session.to_page):
        page.read(message)
    sent, said = {}, 0
    for step in case["steps"]:
        event, n, number = step["event"], step["n"], step.get("number", 0)
        now += 0.1
        ignored = number and number <= page.made
        if event == "taken":
            session.taken(now, n)
        elif event == "drop":
            session.page_lost(now)
            session.page_back(now)
            assert session.to_page[0][0] == reference.ACK
            session.page_message(now, page.back())
        elif ignored:
            session.page_message(now, sent[number])
        else:
            body = b"\0\0\x0e\x10" if event == "alive" else b"\0\1\0\1" * (n == 4)
            sent[number] = page.make(event, body or b"x" * n)
            session.page_message(now, sent[number])
        session.tick(now + 0.05)
        for message in empty(session.to_page):
            page.read(message)
        said = page.acknowledged
        then = "over" if session.reason else f"ack {said}"
        assert ("ignores, " if ignored else "") + then == step["then"], step
    assert session.reason in (None, 12)


@pytest.mark.parametrize("case", named(VECTORS["kept"]))
def test_what_waits_to_be_stored(case):
    store = Storage()
    for step in case["steps"]:
        over = step["at"] >= store.ends_at
        if not over and step["event"] == "sealed":
            store.add(step["at"], bytes(step["n"]))
        elif not over and step["event"] == "stored":
            try:
                store.read(struct.pack(">BQ", reference.STORED, step["n"]))
            except Fault:
                over = True
        then = "over" if over else "stops" if store.is_full() else "reads"
        assert then == step["then"], step


@pytest.mark.parametrize("case", named(VECTORS["start"]))
def test_the_start_of_the_terminal(case):
    session, page = open_session(), Page()
    for message in empty(session.to_page):
        page.read(message)
    session.page_message(0.0, page.make("resize", b"\0\x50\0\x18"))
    started = False
    for step in case["steps"]:
        now, event = step["at"], step["event"]
        if event == "alive":
            session.page_message(now, page.make("alive", struct.pack(">I", 3600)))
        elif event == "typed":
            session.page_message(now, page.make("typed", b"x"))
        elif event == "stored":
            session.store_message(now, struct.pack(">BQ", reference.STORED, 0))
        else:
            session.tick(now)
        if session.reason is not None:
            then = f"over, close {session.reason}"
        elif session.wants_terminal:
            session.terminal_started(now, 1_798_000_000)
            started, then = True, "starts"
        else:
            then = "goes on" if started else "waits"
        assert then == step["then"], step


@pytest.mark.parametrize("case", named(VECTORS["clock"]["machine"]))
def test_the_clock(case):
    clock = Clock()
    for step in case["steps"]:
        now, used = step["at"], True
        if step["event"] == "keepalive":
            clock.keepalive(now, step["left"])
        elif now >= clock.ends_at:
            used = False
        elif step["event"] == "alive":
            try:
                clock.alive(step["left"])
            except Fault:
                used = False
        assert used == step["used"], step
        if used:
            assert clock.ends_at == step["ends_at"]


# --- the recording ------------------------------------------------------------------


def test_the_recording_is_the_vector():
    """The same terminal as the reference's makes the same bytes."""
    text = recording.Text(
        key_of("identity"),
        reference.SESSION,
        "web-1",
        "shell-seb",
        (80, 24),
        1000.0,
        1_798_000_000,
    )
    text.output(1000.2, b"$ ")
    text.output(1001.3, b"ls\r\n\x1b[34mcaf\xc3")
    text.output(1001.301, b'\xa9\x1b[0m "\\ \xe2\x80\xa8')
    text.output(1001.4, b"\xff\xe6\xbc")
    text.resize(1002.0, (120, 40))
    text.sign(1300.0)
    text.mark(1301.0, "connection_lost")
    text.mark(1301.5, "connection_back")
    digest = text.end(1302.0)
    whole = VECTORS["recording"][0]["text"].encode()
    assert text.take() == whole and text.take() == b""
    assert digest == hashlib.sha256(whole).hexdigest()
    with pytest.raises(ValueError):
        text.mark(1302.0, "hello")


# One of each kind that the standard tells apart: what stands alone, what goes on,
# what begins two, three and four bytes, and what is never there.
KINDS_OF_BYTES = bytes.fromhex("41 80 8f 90 9f a0 bf c2 e0 e1 ed f0 f1 f4 ff")


def test_a_replaced_character_comes_when_a_browser_shows_it():
    """Four bytes one by one, so cut everywhere, and the end after each number of
    them: `ed` and `ed a0` are among them."""
    for size in range(1, 5):
        for data in itertools.product(KINDS_OF_BYTES, repeat=size):
            ours, browser = recording.Characters(), reference.Utf8()
            for byte in map(int.to_bytes, data):
                assert ours.read(byte) == browser.decode(byte), data
            assert ours.read(b"", last=True) == browser.decode(b"", True), data


@pytest.mark.parametrize("cut", [b"\xed", b"\xed\xa0"])
def test_a_recording_that_ends_on_a_cut_character(cut):
    text = recording.Text(
        key_of("identity"), reference.SESSION, "", "", (80, 24), 0.0, 0
    )
    text.output(1.0, b"a" + cut)
    text.resize(2.0, (100, 30))
    text.end(3.0)
    seen = [reference.event(line) for line in text.take().splitlines()[1:-1]]
    late = [("o", "\ufffd")] if len(cut) == 1 else []
    first = ("o", "a" + "\ufffd" * (len(cut) - 1) * 2)
    assert seen == [first, ("r", "100x30"), *late]


def test_the_sealed_file_is_the_vector():
    vector = VECTORS["sealed"]
    case = vector["files"][0]
    recipient = forms.load_point(bytes.fromhex(vector["recipient"]))
    key = bytes.fromhex(vector["recording_key"])
    machine = reference.point(reference.IDENTITY)
    sealed = recording.SealedFile(recipient, case["session"], machine, key)
    theirs = bytes.fromhex(case["file"])
    assert sealed.head[:64] == theirs[:64] and len(sealed.head) == 177
    # Its chunks, one by one, are the same bytes; `enc` is new for each file.
    at, text = 177, case["text"].encode()
    while at < len(theirs):
        size = 2 + int.from_bytes(theirs[at : at + 2], "big")
        nonce = (sealed._seal._counter + 1).to_bytes(12, "big")
        plain = sealed._seal._cipher.decrypt(nonce, theirs[at + 2 : at + size], None)
        piece = plain[3 : 3 + int.from_bytes(plain[1:3], "big")]
        assert text.startswith(piece)
        text = text[len(piece) :]
        assert sealed.chunk(piece, not text) == theirs[at : at + size]
        at += size
    assert not text
    for late in (b"x", b""):
        with pytest.raises(ValueError):
            sealed.chunk(late)


def test_each_recording_draws_its_own_key():
    recipient, machine = reference.RECIPIENT, reference.point(reference.IDENTITY)
    files = []
    for _ in range(2):
        made = recording.SealedFile(recipient.public_key(), reference.SESSION, machine)
        files.append(made.head + made.chunk(b"the same text", True))
    for data in files:
        assert reference.open_sealed(
            data, recipient, reference.SESSION, reference.sha(machine)
        ) == ("whole", b"the same text")
        with pytest.raises(InvalidTag):
            AESGCM(bytes(32)).decrypt(bytes(11) + b"\1", data[177 + 2 :], None)
    # The same text at the same place: only another key makes other bytes.
    assert files[0][177:] != files[1][177:]


def test_a_signature_is_the_same_each_time():
    key = key_of("identity")
    assert sign(key, b"x") == sign(key, b"x") == reference.sign_raw(key, b"x")


def test_json_nested_deep_is_not_json():
    for text in (b"[" * 200_000, b'{"a":' * 200_000):
        with pytest.raises(ValueError):
            forms.strict_json(text)


def test_a_signature_has_one_spelling():
    """Longer numbers, a longer length, something after: refused."""
    from_the_page = reference.sign_der(reference.PASSKEY, b"x")
    r, s = decode_dss_signature(from_the_page)
    body = b"".join(
        b"\2" + bytes([len(n) + 1]) + b"\0" + n
        for n in (r.to_bytes(33, "big"), s.to_bytes(33, "big"))
    )
    for signature in (
        b"\x30" + bytes([len(body)]) + body,
        b"\x30\x81" + from_the_page[1:],
        from_the_page + b"\0",
        b"",
    ):
        point = reference.point(reference.PASSKEY)
        assert not webauthn._signed_by(point, signature, b"x")
        assert webauthn._signed_by(point, from_the_page, b"x")


def test_a_point_has_one_form():
    good = reference.point(reference.PASSKEY)
    x, y = good[1:33], good[33:]
    odd = y[-1] & 1
    for bad in (bytes([2 + odd]) + x, bytes([6 + odd]) + x + y, good + b"\0", b""):
        with pytest.raises(ValueError):
            forms.load_point(bad)
    assert forms.point_of(forms.load_point(good)) == good


def test_after_a_bad_frame_no_frame_is_good():
    for bad in (("typed", b""), ("resize", b"\0\1\0\0\1"), ("alive", b"")):
        frames, page = PageFrames(b"\1" * 32), Page()
        frames.open(page.make("resize", struct.pack(">HH", 1000, 1000))[9:])
        with pytest.raises(Fault):
            frames.open(page.make(*bad)[9:])
        with pytest.raises(Fault):
            frames.open(page.make("typed", b"x")[9:])
    frames = PageFrames(b"\1" * 32)
    with pytest.raises(Fault):
        frames.open(bytes(144))
    page = Page()
    page.make("stay")
    with pytest.raises(Fault):
        frames.open(page.make("resize", b"\0\1\0\1")[9:])


def test_the_sizes_of_the_messages_that_arrive():
    side = Transport()
    frame = struct.pack(">BQ", reference.FRAME, 1)
    for bad in (frame, frame + bytes(65_528), b"\x12" + bytes(8), bytes(9)):
        with pytest.raises(Fault):
            side.read(bad)
    assert side.read(frame + bytes(65_527)) == (bytes(65_527), [])
    store = Storage()
    for bad in (b"", b"\x20" + bytes(8), b"\x22" + bytes(7), b"\x22" + bytes(9)):
        with pytest.raises(Fault):
            store.read(bad)


def test_a_chunk_has_1_to_32_768_bytes():
    machine = reference.point(reference.IDENTITY)
    recipient = reference.RECIPIENT.public_key()
    sealed = recording.SealedFile(recipient, reference.SESSION, machine)
    for bad in (b"", bytes(32_769)):
        with pytest.raises(ValueError):
            sealed.chunk(bad)
    assert sealed.chunk(b"x") and sealed.chunk(bytes(32_768), last=True)
