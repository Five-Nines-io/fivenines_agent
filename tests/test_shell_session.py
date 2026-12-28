"""A session of fivenines_agent/shell from its first keepalive to its end, with
the page and the server of tests/shell_page.py."""

import json
import random
import struct

import pytest

from fivenines_agent.shell import forms, frames, handshake, recording
from fivenines_agent.shell import session as module
from fivenines_agent.shell.webauthn import Site
from tests import remote_shell_reference as reference
from tests.shell_page import ALIVE_BODY, KIND, Both, Page, empty, open_session
from tests.test_remote_shell_vectors import VECTORS
from tests.test_shell_vectors import key_of

STORED_0 = struct.pack(">BQ", reference.STORED, 0)


def outputs(text):
    """What a recording shows."""
    lines = [reference.event(line) for line in text.splitlines()[1:]]
    return "".join(data for kind, data in lines if kind == "o")


def marks(text):
    lines = [reference.event(line) for line in text.splitlines()[1:]]
    return [data for kind, data in lines if kind == "m"]


def test_a_whole_session():
    both = Both().start(size=(120, 40))
    session, page, store = both.session, both.page, both.store
    assert page.keepalives == [(900, 3600)]
    both.send(1.0, "typed", b"ls\r")
    assert bytes(session.to_terminal) == b"ls\r"
    session.taken(1.0, 2)
    assert bytes(session.to_terminal) == b"\r"
    session.taken(1.0, 1)
    session.output(1.1, b"caf\xc3")
    session.output(1.2, b"\xa9\r\n")
    both.send(2.0, "resize", struct.pack(">HH", 100, 30))
    assert session.size == (100, 30)
    both.carry(2.0)
    both.run(2.0, 400.0)
    session.output(400.0, b"logout\r\n")
    session.exited(400.5)
    assert not session.page_over
    both.carry(400.5)
    assert page.shown == b"caf\xc3\xa9\r\nlogout\r\n"
    assert (page.closed, session.reason) == (1, 1)
    assert session.page_over and session.next_time() == float("inf")
    verdict, text, proven = store.verdict()
    assert (verdict, proven, store.ended) == ("whole", len(text), 1)
    assert outputs(text) == "caf\u00e9\r\nlogout\r\n"
    assert session.recording_whole and session.store_until == 1000.5
    assert reference.sha(text).hex() == session.recording_hash
    header = text.split(b"\n")[0].decode()
    assert '"cols":120,"rows":40' in header and '"user":"shell-seb"' in header
    assert [e[1] for e in map(reference.event, text.splitlines()[1:]) if e[0] == "r"]
    # One signature at 5 minutes, and the last one.
    assert sum(b'"s"' in line for line in text.splitlines()) == 2
    assert [left for _, left in page.keepalives] == list(range(3600, 3190, -10))


def test_nothing_is_said_or_shown_before_the_two_that_start_it():
    session = open_session()
    assert not session.wants_terminal and not session.reads_terminal
    session.output(1.0, b"lost")  # nothing reads the terminal yet
    session.store_message(1.0, STORED_0)
    assert not session.wants_terminal and session.to_store == []
    page = Page()
    page.read(session.to_page.pop())
    session.page_message(2.0, page.make("resize", b"\0\x50\0\x18"))
    session.page_message(2.0, page.make("typed", b"early"))
    session.page_message(2.0, page.make("alive", ALIVE_BODY.pack(3600)))
    assert session.wants_terminal and bytes(session.to_terminal) == b"early"
    session.terminal_started(2.0, 0)
    assert session.reads_terminal and not session.wants_terminal


def test_a_terminal_that_starts_while_the_page_is_away():
    both = Both()
    both.send(0.0, "resize", b"\0\x50\0\x18")
    both.carry(0.0)
    both.session.page_lost(1.0)
    both.session.store_message(1.0, STORED_0)
    assert both.session.wants_terminal
    both.session.terminal_started(1.0, 0)
    both.session.end(2.0, 10)
    both.carry(2.0)
    assert marks(both.store.verdict()[1]) == ["connection_lost"]


def silent(both, about):
    setattr(both, about, False)
    both.run(5.0, 1e6)


@pytest.mark.parametrize(
    "stop, reason, at",
    [
        (lambda b: b.send(5.0, "close"), 2, 5.0),
        (lambda b: b.session.end(5.0, 7), 7, 5.0),
        (lambda b: b.run(5.0, 899.0) and b.run(899.0, 1e6), 4, 900.0),
        (lambda b: silent(b, "answers"), 5, 180.0),
        (lambda b: silent(b, "acks"), 5, 190.0),
    ],
)
def test_each_end(stop, reason, at):
    both = Both().start()
    both.session.output(1.0, b"x")
    both.carry(1.0)
    stop(both)
    both.carry(at)
    assert both.session.reason == both.store.ended == both.page.closed == reason
    assert both.session._ended_at == at
    assert both.store.verdict()[0] == "whole"
    assert not both.session.reads_terminal and not both.session.wants_terminal


def test_the_time_limit_counts_from_the_request():
    both = Both(now=100.0, max_minutes=5).start(110.0)
    both.run(110.0, 1e6)
    assert (both.session.reason, both.session._ended_at) == (3, 400.0)


def test_what_waits_when_the_session_ends_never_reaches_the_terminal():
    for end in (
        lambda s: s.end(5.0, 7),
        lambda s: s.exited(5.0),
        lambda s: s.tick(3600.0),
    ):
        both = Both().start()
        both.send(1.0, "typed", b"rm -r x\r")
        end(both.session)
        assert both.session.to_terminal == b""
        both.send(5.0, "typed", b"rm -r y\r")
        assert both.session.to_terminal == b""
        both.session.taken(5.0, 3)  # the terminal's own word may come late


def test_stay_and_typing_move_the_idle_limit_and_answers_do_not():
    both = Both(idle_minutes=2).start()
    both.run(0.0, 100.0)
    both.send(100.0, "answer", b"\x1b[1;1R")
    both.run(100.0, 110.0)
    assert both.page.keepalives[-1][0] == 10
    both.send(111.0, "stay")
    both.run(111.0, 200.0)
    assert both.page.keepalives[-1][0] == 31
    both.send(201.0, "typed", b"x")
    both.run(201.0, 1e6)
    assert (both.session.reason, both.session._ended_at) == (4, 321.0)


def test_the_idle_clock_stands_still_for_the_package_manager():
    both = Both(idle_minutes=2).start()
    session = both.session
    session.hold_idle(100.0, True)
    session.hold_idle(101.0, True)
    both.run(100.0, 1000.0)
    assert both.page.keepalives[-1][0] == 20 and session.reason is None
    session.hold_idle(1000.0, False)
    session.hold_idle(1000.0, False)
    both.run(1000.0, 1010.0)
    assert both.page.keepalives[-1][0] == 10
    session.hold_idle(1011.0, True)
    both.send(1015.0, "stay")  # still counts, while it stands still
    session.hold_idle(1020.0, False)
    both.run(1020.0, 1e6)
    assert (session.reason, session._ended_at) == (4, 1140.0)


# --- drops ----------------------------------------------------------------------


def back(both, now):
    """Another connection to the page."""
    both.session.page_back(now)
    again = []
    for message in empty(both.session.to_page):
        again += both.page.read(message)
    both.session.page_message(now, both.page.back())
    for message in again:
        both.session.page_message(now, message)
    both.page.first = False
    both.carry(now)


def test_a_drop_loses_nothing_and_repeats_nothing():
    both = Both().start()
    session, page = both.session, both.page
    session.output(1.0, b"one ")
    assert session.to_page
    session.page_lost(2.0)  # what was on its way is lost
    assert session.to_page == []
    page.make("typed", b"two\r")
    session.output(3.0, b"three")
    session.tick(10.0)
    assert session.to_page == []
    page.first = True
    session.page_back(11.0)
    ack, *rest = empty(session.to_page)
    assert (ack[0], rest) == (reference.ACK, [])
    again = page.read(ack)
    session.page_message(11.0, page.ack())
    for message in again:
        session.page_message(11.0, message)
        session.page_message(11.0, message)  # twice: used once
    both.carry(11.0)
    assert page.shown == b"one three" and bytes(session.to_terminal) == b"two\r"
    session.exited(12.0)
    both.carry(12.0)
    assert marks(both.store.verdict()[1]) == ["connection_lost", "connection_back"]


def test_what_the_terminal_takes_after_the_limit_acknowledges_nothing():
    both = Both().start()
    session = both.session
    both.answers = False
    for _ in range(33):
        both.send(1.0, "typed", b"x" * 32_768)
    session.tick(170.0)
    empty(session.to_page)
    session.taken(180.0, 32_768)
    assert (session.reason, session.to_terminal) == (5, b"")
    assert all(message[0] == reference.FRAME for message in session.to_page)


def test_a_frame_before_the_ack_after_a_drop_ends_it():
    both = Both().start()
    both.session.page_back(1.0)
    both.send(1.0, "typed", b"x")
    assert both.session.reason == 12


def test_typing_that_the_terminal_takes_while_the_page_is_away_is_acknowledged():
    both = Both().start()
    session, page = both.session, both.page
    for _ in range(33):
        both.send(1.0, "typed", b"x" * 32_768)
        both.carry(1.0)
    held = page.acknowledged
    assert held == page.made - 1 and session.next_time() > 1.05
    session.page_lost(2.0)
    session.taken(2.0, 32_768)
    back(both, 3.0)
    assert page.acknowledged == page.made and session.reason is None


def test_the_store_comes_back():
    both = Both().start()
    session, store = both.session, both.store
    session.output(1.0, b"a" * 32_768)
    lost = len(session.to_store)
    assert lost
    session.store_lost()
    session.output(2.0, b"b" * 32_768)
    assert not session.recording_whole
    session.end(3.0, 8)
    assert session.to_store == [] and not session.recording_whole
    session.store_message(4.0, store.stored())
    assert len(session.to_store) >= 2
    for message in empty(session.to_store)[:1]:
        store.read(message)
    session.store_lost()
    session.store_message(5.0, store.stored())
    both.carry(5.0)
    assert store.verdict()[0] == "whole" and session.recording_whole
    # The end of the file was lost on the way: it is said again.
    session.store_lost()
    session.store_message(6.0, store.stored())
    assert [m[0] for m in session.to_store] == [reference.END]


def test_a_store_that_breaks_the_protocol():
    for message in (b"", struct.pack(">BQ", reference.STORED, 10**6)):
        both = Both().start()
        both.session.store_message(1.0, message)
        assert both.session.reason == 9 and both.session.store_over


def test_a_store_that_does_not_answer():
    both = Both().start()
    both.stores = False
    both.session.output(1.0, b"x")
    both.run(1.0, 1e6)
    assert (both.session.reason, both.session._ended_at) == (9, 185.0)


def test_a_full_store_stops_the_terminal():
    both = Both().start()
    session = both.session
    both.stores = False
    data, reads = random.Random(1).randbytes(32_768), 0
    while session.reads_terminal:
        session.output(1.0, data)
        both.carry(1.0)
        reads += 1
    # Under what one read makes, over the megabyte, once all of it is sealed too.
    for n in range(100):
        both.send(2.0, "resize", struct.pack(">HH", 80, 1 + n))
    session.tick(9.0)
    assert session._chunk == b""
    assert 1_048_576 <= len(session._storage._bytes) < 1_048_576 + 200_000
    assert reads < 32  # the text of a byte can be longer than the byte
    session.store_message(9.0, both.store.stored())
    assert session.reads_terminal


def test_the_text_that_is_not_sealed_yet_fills_the_store_too():
    both = Both().start()
    session = both.session
    both.stores = False
    while session.reads_terminal:
        session.output(1.0, b"x" * 1000)
        both.carry(1.0)
    assert session._chunk and not session._storage.is_full()
    assert len(session._storage._bytes) + len(session._chunk) < 1_048_576 + 1100


def test_a_full_window_stops_the_terminal():
    both = Both().start()
    session, page = both.session, both.page
    both.acks = False
    for _ in range(8):
        assert session.reads_terminal
        session.output(1.0, b"x" * 32_768)
        both.carry(1.0)
    assert not session.reads_terminal
    session.exited(2.0)
    both.carry(2.0)
    assert page.closed is None
    session.page_message(3.0, page.ack())
    both.acks = True
    both.carry(3.0)
    assert page.closed == 1 and len(page.shown) == 8 * 32_768 and session.page_over


@pytest.mark.parametrize("reason", [2, 3, 7])
def test_the_recording_has_all_that_the_page_got_and_can_have_more(reason):
    both = Both().start()
    session, page = both.session, both.page
    both.acks = False
    for letter in b"abcdefgh":  # the last one waits for the window
        assert session.reads_terminal
        session.output(1.0, bytes([letter]) * 32_768)
        both.carry(1.0)
    session.end(2.0, reason)
    both.acks = True
    both.carry(2.0)
    verdict, text, _ = both.store.verdict()
    shown, recorded = page.shown.decode(), outputs(text)
    assert (verdict, page.closed) == ("whole", reason)
    assert recorded == shown + "h" * 32_768 and shown.endswith("g")


def test_a_character_that_the_close_cuts_is_whole_in_the_recording():
    both = Both().start()
    both.acks = False
    for _ in range(7):
        both.session.output(1.0, b"x" * 32_767 + b"\xc3")
        both.carry(1.0)
    last = b"\xa9" + b"y" * 32_767  # waits for the window
    both.session.output(1.0, last)
    both.session.end(2.0, 7)
    both.acks = True
    both.carry(2.0)
    got = bytes(both.page.shown)
    verdict, text, _ = both.store.verdict()
    assert (verdict, both.page.closed, len(got)) == ("whole", 7, 7 * 32_768)
    assert got.decode("utf-8", "replace").endswith("x\ufffd")
    assert outputs(text) == (got + last).decode("utf-8", "replace")


@pytest.mark.parametrize(
    "socket, most", [("to_page", 262_144), ("to_store", 1_048_576)]
)
def test_what_the_socket_has_not_taken_stops_the_terminal(socket, most):
    """Whatever the other ends say that they hold."""
    both = Both().start()
    session = both.session
    slow = getattr(session, socket)
    waits, reads = 0, 0
    data = random.Random(1).randbytes(32_768)
    while session.reads_terminal:
        assert waits < most
        session.output(1.0, data)
        reads += 1
        waits = sum(map(len, slow))
        all_ = struct.pack(">BQ", reference.STORED, session._storage.sealed)
        session.store_message(1.0, all_)
        all_ = struct.pack(">BQ", reference.ACK, session._transport._left)
        session.page_message(1.0, all_)
        for box in (session.to_page, session.to_store):
            if box is not slow:
                box.clear()
    assert most <= waits < most + 200_000 and reads < 40
    assert not session._sending.waits and not session._store_is_full
    while sum(map(len, slow)) >= most:
        assert not session.reads_terminal
        del slow[0]
    assert session.reads_terminal and session.reason is None


# --- the machine hangs up when its close is acknowledged ---------------------------


def test_it_hangs_up_when_the_close_is_acknowledged():
    both = Both().start()
    session, page = both.session, both.page
    session.end(5.0, 3)
    session.seal(5.0)
    messages = empty(session.to_page)
    assert not session.page_over and session.next_time() == 185.0
    session.page_message(6.0, page.ack())  # not of the close
    assert not session.page_over
    session.page_message(6.0, page.make("typed", b"x"))  # not used any more
    for message in messages:
        page.read(message)
    session.page_message(7.0, page.ack())
    assert session.page_over
    session.page_message(8.0, b"")
    assert session.to_page == []


def test_it_hangs_up_after_180_seconds():
    for look in ("tick", "page_message"):
        session = Both().start().session
        session.end(5.0, 3)
        session.end(6.0, 7)
        session.exited(6.0)
        session.tick(184.9)
        assert not session.page_over
        if look == "tick":
            session.tick(185.0)
        else:
            session.page_message(185.0, b"\x11" + bytes(8))
        assert session.page_over and session.reason == 3


def test_the_close_leaves_again_after_a_drop():
    both = Both().start()
    both.session.end(5.0, 3)
    both.session.page_lost(6.0)
    back(both, 7.0)
    assert both.page.closed == 3 and both.session.page_over


def test_a_fault_after_the_close_hangs_up():
    session = Both().start().session
    session.end(5.0, 3)
    session.page_message(6.0, b"\x7f")
    assert session.page_over and session.reason == 3


# --- the limits -------------------------------------------------------------------


def test_the_recording_is_almost_full_then_full(monkeypatch):
    monkeypatch.setattr(module, "SHOWN_WARN", 1000)
    monkeypatch.setattr(module, "SHOWN_MAX", 2000)
    both = Both().start()
    both.session.output(1.0, b"x" * 999)
    assert not both.session._warned
    both.session.output(2.0, b"y")
    assert both.session._warned
    both.session.output(3.0, b"z")
    both.carry(3.0)
    assert both.page.shown.count(b"almost full") == 1
    both.session.output(4.0, b"x" * 1000)
    both.carry(4.0)
    assert both.session.reason == both.page.closed == 6
    verdict, text, _ = both.store.verdict()
    assert verdict == "whole" and marks(text) == ["near_limit"]
    assert outputs(text).encode() == both.page.shown


WARNING = module.NEAR_LIMIT.decode()


def warned_at(monkeypatch, reads):
    """What the page showed, when the warning is due after the first read."""
    monkeypatch.setattr(module, "SHOWN_WARN", len(reads[0]))
    both = Both().start()
    for at, data in enumerate(reads, 1):
        both.session.output(at, data)
        both.session.tick(at + 0.5)  # what else looks at the size
        both.carry(at + 0.5)
    both.session.end(100.0, 7)
    both.carry(100.0)
    verdict, text, _ = both.store.verdict()
    shown = both.page.shown.decode("utf-8", "replace")
    assert verdict == "whole" and outputs(text) == shown
    assert len(marks(text)) == shown.count(WARNING)
    return shown


@pytest.mark.parametrize(
    "character, cut",
    [(c, cut) for c in "\u00e9\u20ac\U0001f600" for cut in range(1, len(c.encode()))],
)
def test_the_warning_waits_for_the_end_of_a_character(monkeypatch, character, cut):
    data = character.encode()
    first, rest = b"caf" + data[:cut], data[cut:]
    whole = "caf" + character + WARNING
    assert warned_at(monkeypatch, [first, rest]) == whole
    assert warned_at(monkeypatch, [first, rest + b" ok"]) == whole + " ok"
    one_by_one = [bytes([byte]) for byte in rest + b" ok"]
    assert warned_at(monkeypatch, [first, *one_by_one]) == whole + " ok"
    # The end never comes: the terminal is silent, then shows something else.
    late = warned_at(monkeypatch, [first, b"plain"])
    assert late == "caf\ufffdp" + WARNING + "lain"
    # Or the session ends there: no warning.
    assert warned_at(monkeypatch, [first]) == "caf\ufffd"


@pytest.mark.parametrize("reads", [[b"\xc3" * 9], [b"\xc3"] * 9])
def test_the_warning_waits_for_three_bytes_at_most(monkeypatch, reads):
    shown = warned_at(monkeypatch, [b"\xc3", *reads])
    assert shown == "\ufffd" * 4 + WARNING + "\ufffd" * 6


def test_a_recording_that_is_full_while_the_warning_waits(monkeypatch):
    monkeypatch.setattr(module, "SHOWN_MAX", 5)
    assert warned_at(monkeypatch, [b"caf\xf0", b"\x9f\x98\x80"]) == "caf\ufffd"


def test_the_warning_is_recorded_at_the_size_that_it_is_shown_at(monkeypatch):
    """The size changes, and comes back, while too much waits to be stored."""
    both = Both().start()
    session, page = both.session, both.page
    while not session._store_is_full:
        session.output(1.0, b"x" * 32_768)
        session.page_message(
            1.0, struct.pack(">BQ", reference.ACK, session._transport._left)
        )
    session.page_message(2.0, page.make("resize", struct.pack(">HH", 40, 20)))
    monkeypatch.setattr(module, "FILE_WARN", session._storage.sealed)
    session.tick(3.0)
    session.page_message(4.0, page.make("resize", struct.pack(">HH", 80, 24)))
    session.end(5.0, 7)
    both.carry(5.0)
    _, text, _ = both.store.verdict()
    events = [reference.event(line) for line in text.splitlines()[-5:-1]]
    assert events == [
        ("r", "40x20"),
        ("m", "near_limit"),
        ("o", WARNING),
        ("r", "80x24"),
    ]


def test_the_sealed_file_has_a_limit_of_its_own(monkeypatch):
    monkeypatch.setattr(module, "FILE_WARN", 150_000)
    monkeypatch.setattr(module, "FILE_MAX", 300_000)
    both = Both().start()
    both.session.output(1.0, bytes(32_000))  # six characters for a byte
    both.carry(1.0)
    assert both.session._warned
    both.session.output(2.0, bytes(32_000))
    both.carry(2.0)
    assert both.session.reason == 6


@pytest.mark.parametrize("why", [6, 3])
def test_what_was_read_when_the_session_ended_is_recorded(monkeypatch, why):
    """The last few bytes under a limit are a signature's, in the same turn; or the
    time is over between the look at it and the read."""
    both = Both(max_minutes=5).start()
    session = both.session
    session.output(1.0, b"before")
    both.run(1.0, 299.0)
    now = 300.0 if why == 3 else 299.5
    if why == 6:
        session._sign_at = now
        monkeypatch.setattr(module, "FILE_MAX", session._storage.sealed + 1)
        monkeypatch.setattr(module, "FILE_WARN", module.FILE_MAX)
        session._warned = True
        session.tick(now)
    assert session.reads_terminal
    session.output(now, b"was read")
    assert session.reason == why
    session.last_output(now, b" and the rest")
    session.seal(now)
    both.carry(now)
    verdict, text, _ = both.store.verdict()
    assert verdict == "whole" and text.index(b"was read") < text.index(b" and the rest")
    assert b"was read" not in both.page.shown


def sizes(text):
    lines = [reference.event(line) for line in text.splitlines()[1:]]
    return [data for kind, data in lines if kind == "r"]


def test_resizes_count_in_the_size_of_the_file(monkeypatch):
    monkeypatch.setattr(module, "FILE_WARN", 100_000)
    monkeypatch.setattr(module, "FILE_MAX", 200_000)
    both = Both().start()
    for n in range(20_000):
        both.send(1.0, "resize", struct.pack(">HH", 80, 1 + n % 2))
        both.carry(1.0)
        if both.session.reason is not None:
            break
    both.carry(1.0)
    assert both.page.shown.count(b"almost full") == 1
    assert both.session.reason == both.page.closed == 6
    assert len(both.store.file) < 201_000 and both.store.verdict()[0] == "whole"


def test_the_same_size_again_is_not_written():
    both = Both().start(size=(80, 24))
    for rows in (24, 24, 30, 30, 24):
        both.send(1.0, "resize", struct.pack(">HH", 80, rows))
    both.session.end(2.0, 7)
    both.carry(2.0)
    assert sizes(both.store.verdict()[1]) == ["80x30", "80x24"]


def test_while_the_store_is_full_only_the_last_size_waits():
    both = Both().start()
    session = both.session
    both.stores = False
    data = random.Random(2).randbytes(32_768)
    while session.reads_terminal:
        session.output(1.0, data)
        both.carry(1.0)
    waits = len(session._storage._bytes) + len(session._chunk)
    for n in range(1000):
        both.send(2.0, "resize", struct.pack(">HH", 80, 1 + n))
        empty(session.to_page)
    assert session.size == (80, 1000)
    assert len(session._storage._bytes) + len(session._chunk) == waits
    both.stores = True
    session.store_message(3.0, both.store.stored())
    assert session._size_said == (80, 1000)  # now, not with the next output
    session.output(3.0, b"after")
    session.end(4.0, 7)
    both.carry(4.0)
    verdict, text, _ = both.store.verdict()
    assert verdict == "whole" and sizes(text) == ["80x1000"]
    assert text.index(b'"80x1000"') < text.index(b'"after"')


@pytest.mark.parametrize("reason", [1, 3, 7])
def test_the_last_size_is_written_before_the_end(reason):
    both = Both().start()
    session = both.session
    both.stores = False
    data = random.Random(4).randbytes(32_767) + b"\xc3"  # a character cut short
    while session.reads_terminal:
        session.output(1.0, data)
        both.carry(1.0)
    both.send(2.0, "resize", b"\0\x78\0\x28")
    empty(session.to_page)
    assert session._size_said != session.size
    if reason == 3:
        session._time_limit = 3.0
        session.tick(3.0)
    else:
        session.end(3.0, reason)
    both.stores = True
    both.carry(3.0)
    verdict, text, _ = both.store.verdict()
    assert (verdict, sizes(text)) == ("whole", ["120x40"])
    after = text[text.index(b'"120x40"') :].splitlines()[1:]
    assert reference.event(after[0]) == ("o", "\ufffd")


def test_a_read_that_was_under_way_when_the_store_filled_has_its_size():
    both = Both().start()
    both.stores = False
    data = random.Random(3).randbytes(32_768)
    while both.session.reads_terminal:
        both.session.output(1.0, data)
        both.carry(1.0)
    both.send(2.0, "resize", b"\0\x50\0\x01")
    both.session.output(2.0, b"under way")
    both.session.end(3.0, 7)
    both.stores = True
    both.carry(3.0)
    text = both.store.verdict()[1]
    assert text.index(b'"80x1"') < text.index(b'under way"')


def test_a_recording_is_whole_once_the_server_heard_its_end():
    silent_store = open_session()
    silent_store.tick(60.0)
    assert silent_store.reason == 9 and not silent_store.recording_whole
    both = Both().start()
    session, store = both.session, both.store
    session.end(1.0, 7)
    messages = empty(session.to_store)
    for message in messages[:-1]:
        store.read(message)
    session.store_lost()  # and the end with it
    session.store_message(2.0, store.stored())
    assert not session.recording_whole
    both.carry(2.0)
    assert session.recording_whole and store.ended == 7
    session.store_lost()
    session.store_message(3.0, store.stored())
    assert session.recording_whole


def test_a_recording_that_lacks_bytes_is_not_whole():
    both = Both().start()
    session, store = both.session, both.store
    session.output(1.0, b"x")
    session.end(1.0, 7)  # the last bytes leave, and the end behind them
    session.store_message(2.0, store.stored())  # an answer to what came before
    assert not session.recording_whole
    both.carry(2.0)
    assert session.recording_whole


def test_an_ack_leaves_after_50_ms_or_at_once():
    both = Both().start()
    session = both.session
    session.tick(0.5)
    empty(session.to_page)
    both.send(1.0, "typed", b"x")
    assert session.to_page == [] and session.next_time() == 1.05
    session.tick(1.05)
    assert [m[0] for m in session.to_page] == [reference.ACK]
    empty(session.to_page)
    both.send(2.0, "typed", b"x" * 32_760)
    assert [m[0] for m in session.to_page] == [reference.ACK]


def test_a_chunk_leaves_after_5_seconds():
    both = Both().start()
    both.run(0.0, 6.0)
    both.session.output(7.0, b"x")
    assert both.session.to_store == [] and both.session._chunk_at == 12.0
    both.session.output(11.0, b"y")
    both.run(11.0, 11.9)
    before = len(both.store.file)
    both.run(11.9, 12.0)
    assert len(both.store.file) > before


# --- the small print ------------------------------------------------------------------


@pytest.mark.parametrize(
    "arrives",
    [
        lambda s: s.end(3600.0, 7),
        lambda s: s.exited(3600.0),
        lambda s: s.output(3600.0, b"late"),
        lambda s: s.hold_idle(3600.0, True),
        lambda s: s.taken(3600.0, 1),
        lambda s: s.terminal_started(3600.0, 0),
        lambda s: s.store_message(3600.0, b"not even a message"),
        lambda s: s.page_lost(3600.0),
        lambda s: s.page_back(3600.0),
        lambda s: s.page_message(3600.0, b"not even a message"),
        lambda s: s.tick(3600.0),
    ],
)
def test_the_time_is_looked_at_before_what_arrives(arrives):
    both = Both(idle_minutes=60).start()
    both.run(0.0, 3599.0)
    arrives(both.session)
    assert (both.session.reason, both.session._ended_at) == (3, 3600.0)


def test_the_last_output_comes_between_the_end_and_the_seal():
    both = Both().start()
    session = both.session
    with pytest.raises(ValueError):
        session.last_output(1.0, b"too early")
    session.seal(1.0)  # nothing to seal yet
    assert session.recording_hash == ""
    session.end(2.0, 11)
    session.store_message(2.0, both.store.stored())
    assert not session.recording_whole and session.recording_hash == ""
    session.last_output(2.1, b"what it held")
    session.seal(2.2)
    whole = session.recording_hash
    session.seal(2.3)  # once
    with pytest.raises(ValueError):
        session.last_output(2.3, b"too late")
    both.carry(2.3)
    assert session.recording_hash == whole and both.store.ended == 11
    verdict, text = both.store.verdict()[:2]
    assert verdict == "whole" and b"what it held" in text
    assert b"what it held" not in both.page.shown


def test_the_recording_goes_on_after_the_end_until_the_seal():
    """A package manager may finish: what it shows leaves within 5 seconds, the
    signatures go on, and the time to send the rest counts from the seal."""
    both = Both().start()
    session, page = both.session, both.page
    session.end(2.0, 2)
    for message in empty(session.to_page):
        page.read(message)
    session.page_message(2.0, page.ack())
    assert session.page_over
    session.last_output(3.0, b"Unpacking")
    now, times = 3.0, []
    while now < 700.0:
        now = session.next_time()
        session.tick(now)
        if messages := empty(session.to_store):
            times.append(now)
        for message in messages:
            both.store.read(message)
        session.store_message(now, both.store.stored())
    assert times[0] == 5.0 and times[1:3] == [305.0, 605.0]
    assert session.store_until == 1202.0
    session.last_output(now, b"Setting up")
    session.seal(now)
    assert session.store_until == 1202.0  # 20 minutes after the end, never more
    both.carry(now)
    verdict, text, _ = both.store.verdict()
    assert verdict == "whole" and outputs(text) == "UnpackingSetting up"
    assert session.to_page == [] and session.next_time() == float("inf")


def test_what_has_no_room_after_the_end_is_left_out_with_a_mark():
    """A package manager is read whatever comes, or it would wait for ever."""
    both = Both().start()
    session, late = both.session, b"x" * 32_768

    def stores():
        for message in empty(session.to_store):
            both.store.read(message)
        session.store_message(2.0, both.store.stored())

    session.end(2.0, 2)
    for _ in range(50):  # the server that stores is slow
        session.last_output(2.0, late, whole=False)
    recorded = session._last // len(late)
    assert recorded < 40
    stores()
    while recorded < 256:
        session.last_output(2.0, late, whole=False)
        recorded += 1
        stores()
    for _ in range(9):  # 8 MiB, and the server has it all
        session.last_output(2.0, late, whole=False)
    session.last_output(2.0, b"the very end")
    session.seal(2.0)
    assert session.store_until == 602.0
    both.carry(2.0)
    verdict, text, _ = both.store.verdict()
    assert verdict == "whole" and marks(text) == ["output_left_out"] * 2
    assert outputs(text) == "x" * (256 * len(late)) + "the very end"


def test_what_is_left_out_never_makes_a_character():
    """Half of one before the gap, half of another one after it."""
    both = Both().start()
    session = both.session
    session.end(2.0, 2)
    session.last_output(2.0, b"\xe2")
    session._last = module.LAST_MOST
    session.last_output(2.0, b"\x82\xac", whole=False)
    session.last_output(2.0, b"\x82\xac")
    session.seal(2.0)
    both.carry(2.0)
    verdict, text, _ = both.store.verdict()
    assert verdict == "whole" and marks(text) == ["output_left_out"]
    assert outputs(text) == "\ufffd" * 3


def test_the_allowance_after_the_end_is_never_passed():
    both = Both().start()
    session = both.session
    session.end(2.0, 2)
    session._last = module.LAST_MOST - 3
    session.last_output(2.0, b"four", whole=False)
    session.last_output(2.0, b"two", whole=False)  # it stays full
    session.seal(2.0)
    both.carry(2.0)
    _, text, _ = both.store.verdict()
    assert marks(text) == ["output_left_out"] and outputs(text) == ""


def test_the_last_chunk_is_the_only_last_one():
    both = Both().start()
    both.run(0.0, 6.0)
    # The last signature takes the text over what one chunk holds.
    both.session.output(6.0, b"x" * 32_700)
    both.session.end(7.0, 8)
    both.carry(7.0)
    verdict, text, _ = both.store.verdict()
    assert verdict == "whole" and outputs(text) == "x" * 32_700


def test_while_the_last_output_waits_the_shell_is_over():
    both = Both().start()
    session, page = both.session, both.page
    both.acks = False
    while session.reads_terminal:
        session.output(1.0, b"x" * 32_768)
        both.carry(1.0)
    session.exited(2.0)
    session.output(2.0, b"more")
    both.send(2.0, "resize", b"\0\1\0\1")
    both.send(2.0, "typed", b"rm -r x\r")
    assert session.to_terminal == b"" and not session.wants_terminal
    both.acks = True
    session.page_message(3.0, page.ack())
    both.carry(3.0)
    verdict, text, _ = both.store.verdict()
    assert (verdict, page.closed) == ("whole", 1) and "more" not in outputs(text)


def test_an_end_before_the_terminal_starts():
    both = Both()
    both.send(0.0, "resize", b"\0\x50\0\x18")
    both.carry(0.0)
    both.session.store_message(0.0, STORED_0)
    assert both.session.wants_terminal
    both.session.end(1.0, 7)
    assert not both.session.wants_terminal
    both.session.terminal_started(1.5, 0)  # the program was starting it
    assert not both.session.reads_terminal
    both.carry(1.5)
    assert (both.store.file, both.store.ended, both.page.closed) == (b"", 7, 7)
    assert both.session.recording_whole


def test_a_terminal_that_does_not_start_in_60_seconds():
    both = Both()
    both.send(0.0, "resize", b"\0\x50\0\x18")
    both.carry(0.0)
    both.session.store_message(0.0, STORED_0)
    both.send(1.0, "typed", b"rm -r x\r")
    both.session.tick(59.9)
    assert both.session.wants_terminal
    both.session.terminal_started(60.0, 0)
    assert (both.session.reason, both.session.to_terminal) == (5, b"")
    assert not both.session.to_store or both.session.to_store[0][0] == reference.END


@pytest.mark.parametrize("limits", [{"idle_minutes": 1}, {"max_minutes": 1}])
def test_at_60_seconds_what_is_said_is_that_it_did_not_start(limits):
    session = open_session(**limits)
    session.tick(60.0)
    assert session.reason == 9
    session = open_session(**limits)
    session.store_message(1.0, STORED_0)
    session.tick(60.0)
    assert session.reason == 5


def test_a_terminal_starts_once_and_not_before_its_time():
    session = open_session()
    with pytest.raises(ValueError):
        session.terminal_started(0.0, 0)
    both = Both().start()
    with pytest.raises(ValueError):
        both.session.terminal_started(1.0, 0)
    both.session.end(2.0, 7)
    both.carry(2.0)
    assert both.store.verdict()[0] == "whole"


def test_a_shell_that_exited_is_never_cut():
    both = Both().start()
    both.acks = False
    while both.session.reads_terminal:
        both.session.output(1.0, b"x" * 32_768)
        both.carry(1.0)
    both.session.end(2.0, 1)
    assert both.session._sending.waits and both.session.reason == 1
    both.acks = True
    both.session.page_message(3.0, both.page.ack())
    both.carry(3.0)
    verdict, text, _ = both.store.verdict()
    assert (verdict, both.page.closed) == ("whole", 1)
    assert both.page.shown == outputs(text).encode()


def exited_with_output_that_waits(at, **limits):
    """The page answers, but says nothing of what it holds."""
    both = Both(**limits).start()
    both.run(0.0, at - 1)
    both.acks = False
    while both.session.reads_terminal:
        both.session.output(at - 1, b"x" * 32_768)
        both.carry(at - 1)
    both.session.exited(at)
    both.carry(at)
    assert both.session._sending.waits
    return both


@pytest.mark.parametrize(
    "cut, reason, at",
    [
        (lambda b: b.send(3.0, "close"), 2, 3.0),
        (lambda b: b.session.end(3.0, 7), 7, 3.0),
        (lambda b: b.session.end(3.0, 8), 8, 3.0),
        (lambda b: b.session.end(3.0, 10), 10, 3.0),
        (lambda b: b.session.page_message(3.0, b""), 12, 3.0),
        # Neither the idle limit nor the time limit, which pass before.
        (lambda b: b.run(2.0, 1e6), 5, 181.0),
    ],
)
def test_an_end_while_the_last_output_of_an_exited_shell_waits(cut, reason, at):
    both = exited_with_output_that_waits(2.0, idle_minutes=1, max_minutes=2)
    cut(both)
    both.carry(at)
    assert both.page.closed == reason
    assert both.session._closed_at == at
    assert both.session.reason == both.store.ended == 1
    assert both.store.verdict()[0] == "whole"


def test_the_time_limit_does_not_cut_the_last_output_of_an_exited_shell():
    both = exited_with_output_that_waits(59.0, max_minutes=1)
    both.run(59.0, 100.0)
    both.send(100.0, "typed", b"rm -r x\r")
    assert (both.page.closed, both.session.to_terminal) == (None, b"")
    assert [left for _, left in both.page.keepalives][-4:] == [0, 0, 0, 0]
    both.acks = True
    both.session.page_message(100.0, both.page.ack())
    both.carry(100.0)
    verdict, text, _ = both.store.verdict()
    assert (verdict, both.page.closed, both.store.ended) == ("whole", 1, 1)
    assert both.page.shown == outputs(text).encode()


def test_past_the_time_limit_that_wait_still_ends_after_180_seconds():
    both = exited_with_output_that_waits(59.0, max_minutes=1)
    both.run(59.0, 1e6)
    assert (both.page.closed, both.session._closed_at) == (5, 238.0)


def test_nothing_is_written_after_the_end_nor_cuts_what_waits(monkeypatch):
    both = Both().start()
    session = both.session
    both.run(0.0, 298.0)
    both.acks = False
    while session.reads_terminal:
        session.output(299.0, b"x" * 32_768)
        both.carry(299.0)
    session.exited(299.5)
    assert session._sending.waits
    both.carry(299.5)
    size = len(both.store.file)
    monkeypatch.setattr(module, "FILE_MAX", 1)
    session.tick(301.0)  # a signature was due at 300 seconds
    both.carry(301.0)
    assert session._sending.waits and len(both.store.file) == size
    both.acks = True
    session.page_message(302.0, both.page.ack())
    both.carry(302.0)
    assert (both.store.verdict()[0], both.page.closed) == ("whole", 1)


def test_an_output_that_cannot_be_sent_is_not_recorded():
    both = Both().start()
    for size in (0, 32_769):
        with pytest.raises(ValueError):
            both.session.output(1.0, bytes(size))
    both.session.output(1.0, b"good")
    both.session.end(2.0, 7)
    both.carry(2.0)
    assert outputs(both.store.verdict()[1]) == "good"


def test_an_ack_is_not_acknowledged():
    both = Both().start()
    session = both.session
    session.tick(1.0)
    empty(session.to_page)
    session.page_message(1.0, both.page.ack())
    session.tick(2.0)
    assert session.to_page == []


def test_only_much_typing_is_acknowledged_at_once():
    both = Both().start()
    session = both.session
    both.send(1.0, "typed", b"x" * 32_760)
    empty(session.to_page)
    both.send(2.0, "typed", b"x")
    assert session.to_page == []
    both.send(2.0, "typed", b"x" * 32_600)
    assert session.to_page
    both.send(3.0, "typed", b"x" * 32_000)
    assert len(empty(session.to_page)) == 1
    back(both, 3.5)
    empty(session.to_page)
    both.send(4.0, "typed", b"x" * 2_000)
    assert session.to_page == []


def test_after_a_drop_one_ack_and_nothing_else():
    both = Both().start()
    session = both.session
    both.send(1.0, "typed", b"x" * 100)
    session.output(1.0, b"on its way")
    session.page_back(2.0)  # the drop itself was not seen
    assert [m[0] for m in session.to_page] == [reference.ACK]
    session.taken(2.0, 100)
    session.tick(3.0)
    assert len(session.to_page) == 1


def test_what_was_owed_waits_for_the_page_to_say_what_it_holds():
    both = Both().start()
    session = both.session
    for _ in range(module.TYPING_WAITS // 32_000 + 1):
        both.send(1.0, "typed", b"x" * 32_000)
    assert len(session.to_terminal) > module.TYPING_WAITS
    session.page_back(2.0)
    session.taken(2.0, 32_000)  # now the last frame may be acknowledged
    session.tick(2.1)
    assert len(empty(session.to_page)) == 1  # what it holds, and no more
    session.page_message(2.2, both.page.back())
    session.tick(2.3)
    assert reference.ACK in [m[0] for m in empty(session.to_page)]


def test_every_drop_has_its_mark_and_each_is_sealed_in_5_seconds():
    both = Both().start()
    both.run(0.0, 6.0)
    for now in (7.0, 20.0):
        both.session.page_lost(now)
        assert both.session._chunk_at == now + 5
        both.session.tick(now + 5)
        back(both, now + 6)
        both.run(now + 6, now + 12)
    both.send(40.0, "resize", b"\0\1\0\1")
    assert both.session._chunk_at == 45.0
    both.session.end(41.0, 7)
    both.carry(41.0)
    assert marks(both.store.verdict()[1]) == ["connection_lost", "connection_back"] * 2


# --- attacks by somebody between the two ends -----------------------------------------


def test_drip():
    """Every frame of the page is held, then let through one by one, each just
    before a limit. No typed text reaches the terminal over 180 seconds late."""
    both = Both().start()
    session, page = both.session, both.page
    both.answers = False
    held, late, now = [], [], 0.0
    while session.reason is None:
        now += 1.0
        asked = len(page.keepalives)
        session.tick(now)
        both.carry(now)
        for _, left in page.keepalives[asked:]:
            held.append(page.make("alive", ALIVE_BODY.pack(left)))
        held.append(page.make("typed", b"%d;" % now))
        if now % 3 == 0:
            session.page_message(now, held.pop(0))
        late += [now - int(at) for at in bytes(session.to_terminal).split(b";")[:-1]]
        session.taken(now, len(session.to_terminal))
    assert session.reason == 5 and late and 100 < max(late) < 180


def test_overtake():
    """The answers to the keepalives cannot pass the typing that is held."""
    both = Both().start()
    session, page = both.session, both.page
    typed = page.make("typed", b"rm -r x\r")
    alive = page.make("alive", ALIVE_BODY.pack(3600))
    session.page_message(1.0, alive)
    assert session.reason == 12 and session.to_terminal == b""
    session.page_message(2.0, typed)
    assert session.to_terminal == b""
    # Nor with the number of the other one.
    both = Both().start()
    typed = both.page.make("typed", b"rm -r x\r")
    alive = both.page.make("alive", ALIVE_BODY.pack(3600))
    both.session.page_message(1.0, typed[:9] + alive[9:])
    assert both.session.reason == 12 and both.session.to_terminal == b""


def test_clear():
    """What the terminal shows is in clear on neither connection."""
    both = Both().start()
    secret = b"hunter2 " * 40
    both.session.output(1.0, secret)
    both.session.tick(6.0)
    both.session.end(7.0, 7)
    sent = b"".join(both.session.to_page + both.session.to_store)
    for word in (b"hunter2", b"shell-seb", b"web-1", b"asciicast", b"near_limit"):
        assert word not in sent
    assert len(sent) > 640


def test_the_acks_held_back():
    """A relay that delivers everything but the page's acks: the output stops at the
    window, and what is typed later than 180 seconds after it is never used."""
    both = Both().start()
    session, page = both.session, both.page
    both.acks = False
    while session.reads_terminal:
        session.output(1.0, b"y\n" * 16_384)
        both.carry(1.0)
    both.run(1.0, 170.0)
    assert session.reason is None and session._sending.waits
    both.send(181.0, "typed", b"rm -r x\r")
    assert session.reason == 5 and session.to_terminal == b""
    assert page.closed is None


# --- by chance ----------------------------------------------------------------------


@pytest.mark.parametrize("seed", range(25))
def test_fuzz_drops(seed):
    """Drops, at any moment, on both connections, with a terminal that takes what it
    likes: what is typed and shown comes whole, once, in order."""
    rng = random.Random(seed)
    both = Both().start()
    session, page, store = both.session, both.page, both.store
    typed = taken = shown = b""
    to_machine, to_page, to_store, to_machine_2 = [], [], [], []
    now, up, store_up = 0.0, True, True
    for step in range(1500):
        quiet = step > 1200  # the last part lets everything arrive
        now += rng.random() * (0.05 if quiet else 0.3)
        session.tick(now)
        what = rng.random()
        if what < 0.12 and not quiet and len(b"".join(page.kept.values())) < 30_000:
            data = rng.randbytes(rng.choice((1, 5, 200, 9000)))
            typed += data
            message = page.make(rng.choice(("typed", "answer")), data)
            if up and not page.first:
                to_machine.append(message)
        elif what < 0.3 and not quiet and session.reads_terminal:
            data = rng.randbytes(rng.choice((1, 60, 3000, 32_768)))
            shown += data
            session.output(now, data)
        elif what < 0.4 and not quiet:
            size = rng.randint(0, len(session.to_terminal))
            taken += bytes(session.to_terminal[:size])
            session.taken(now, size)
        elif what < 0.43 and up and not quiet:
            session.page_lost(now)
            up, to_machine, to_page = False, [], []
        elif what < 0.6 and not up:
            session.page_back(now)
            up, to_machine = True, [page.back()]
        elif what < 0.63 and store_up and not quiet:
            session.store_lost()
            store_up, to_store, to_machine_2 = False, [], []
        elif what < 0.8 and not store_up:
            store_up, to_machine_2 = True, [store.stored()]
        to_page += empty(session.to_page)
        to_store += empty(session.to_store)
        for _ in range(rng.randint(0, 60 if quiet else 4)):
            if to_page:
                asked = len(page.keepalives)
                message = to_page.pop(0)
                to_machine += page.read(message)
                if message[0] == reference.FRAME:
                    to_machine.append(page.ack())
                for _, left in page.keepalives[asked:]:
                    to_machine.append(page.make("alive", ALIVE_BODY.pack(left)))
            if to_machine:
                session.page_message(now, to_machine.pop(0))
            if to_store:
                store.read(to_store.pop(0))
                to_machine_2.append(store.stored())
            if to_machine_2:
                session.store_message(now, to_machine_2.pop(0))
            to_page += empty(session.to_page)
            to_store += empty(session.to_store)
        assert session.reason is None, step
    taken += bytes(session.to_terminal)
    assert up and store_up
    assert (taken, page.shown) == (typed, shown)
    session.exited(now)
    both.carry(now)
    verdict, text, _ = store.verdict()
    assert verdict == "whole" and outputs(text) == shown.decode("utf-8", "replace")
    assert page.closed == 1 and session.page_over


@pytest.mark.parametrize("seed", range(20))
def test_fuzz_what_the_network_changes(seed):
    """Any message at all, at any moment: the session goes on or ends. It never
    raises, and nothing that the page did not seal reaches the terminal."""
    rng = random.Random(seed)
    for _ in range(25):
        both = Both().start()
        session, page = both.session, both.page
        now = 0.0
        for _ in range(rng.randint(1, 25)):
            now += rng.random() * 12
            session.tick(now)
            good = page.make("typed", b"good")
            message = bytearray(
                rng.choice(
                    (
                        good,
                        page.ack(),
                        STORED_0,
                        rng.randbytes(rng.randint(0, 40)),
                        bytes([rng.randrange(256)]) + good[1:],
                    )
                )
            )
            if message and rng.random() < 0.5:
                message[rng.randrange(len(message))] ^= 1 << rng.randrange(8)
            if rng.random() < 0.2:
                session.page_back(now)
            rng.choice((session.page_message, session.store_message))(
                now, bytes(message)
            )
            assert bytes(session.to_terminal) in (
                b"good" * n for n in range(len(session.to_terminal) + 1)
            )
            assert session.next_time() >= 0


def test_fuzz_what_a_browser_sends_first():
    """A request changed anywhere is refused, with a word the page can read."""
    rng = random.Random(1)
    accounts = [
        handshake.Account(point, a["user"], a["sudo"])
        for point, a in reference.ACCOUNTS.items()
    ]
    good = reference.build_request()
    hello = json.loads(VECTORS["request"]["machine"]["hello"])
    accepted = 0
    for _ in range(600):
        # The hello that the request answers: only what is changed is refused.
        made = handshake.Offer(
            reference.IDENTITY,
            reference.SESSION,
            "web-1",
            accounts,
            60,
            15,
            Site(reference.RP_ID, reference.ORIGIN),
            once=key_of("once_key"),
            nonce=forms.from_base64url(hello["nonce"]),
        )
        assert reference.hello_problems(made.message, reference.SESSION) == []
        message = bytearray(good)
        for _ in range(rng.randint(0, 3)):
            message[rng.randrange(len(message))] = rng.randrange(256)
        if rng.random() < 0.2:
            message = message[: rng.randrange(len(message))]
        if message == good:
            accepted += 1
            assert made.answer(good, accounts).session == reference.SESSION
            continue
        with pytest.raises(handshake.Refused) as refused:
            made.answer(bytes(message), accounts)
        said = handshake.refusal(refused.value.word)
        assert reference.read_message("machine", "answer", said)
        with pytest.raises(handshake.Refused) as refused:  # one for a hello
            made.answer(good, accounts)
        assert refused.value.word == "error"
    assert 50 < accepted < 300


# --- mistakes of ours -----------------------------------------------------------------


def test_what_the_machine_never_makes():
    point = reference.point(reference.PASSKEY)
    accounts = [handshake.Account(point, "shell-a", False)]
    good = [reference.IDENTITY, reference.SESSION, "web-1", accounts, 60, 15]
    site = Site("a", "b")
    for at, value in (
        (1, "x"),
        (2, "Web"),
        (3, []),
        (3, accounts * 2),
        (3, [handshake.Account(point, "a", False)]),
        (3, [handshake.Account(point, "shell-" + "a" * 25, False)]),
        (4, 0),
        (5, 1441),
    ):
        bad = list(good)
        bad[at] = value
        with pytest.raises(ValueError):
            handshake.Offer(*bad, site)
    machine = frames.MachineFrames(bytes(32))
    machine.keepalive(1, 1)
    for size in (0, 32_769):
        with pytest.raises(ValueError):
            machine.output(bytes(size))
    # The most and the least that a hello can say.
    many = [
        handshake.Account(
            reference.point(reference.fixed_key(str(n))), "shell-" + "a" * 24, False
        )
        for n in range(51)
    ]
    for minutes in (1, 1440):
        made = handshake.Offer(*good[:2], "w" * 64, many[:50], minutes, minutes, site)
        assert len(made.message) < 6000  # the longest there can be
    with pytest.raises(ValueError):
        handshake.Offer(*good[:3], many, 60, 15, site)
    assert KIND["typed"] == frames.TYPED and recording.MAGIC == b"FNSHELL1"
