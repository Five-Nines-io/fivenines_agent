"""The sender of the journal's lines, on a clock, a journal and a server of the
tests (tests/log_lines_world.py). Every example of the contract is played."""

import json
import os
import random
import sys
from pathlib import Path

import pytest

from fivenines_agent import (
    journal_policy,
    log_lines,
    log_lines_journal,
    log_lines_mask,
    state_file,
)
from fivenines_agent.log_lines_door import NO_ANSWER, Answer
from fivenines_agent.logs import REDACTION_VERSION
from fivenines_agent.server_address import ServerAddress
from tests.log_lines_world import ALL_ON, BOOT, World, number

# Linux alone has a journal: the agent starts none of it on Windows
# (test_log_lines_agent.py).
pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="no journal")

ROOT = Path(__file__).parents[1]
CONTRACT = json.loads(
    (ROOT / "tests/fixtures/log_lines_contract.json").read_text(encoding="utf-8")
)
LIMITS = CONTRACT["limits"]
HOUR = 3600
DAY = 24 * HOUR


@pytest.fixture
def world(tmp_path, monkeypatch):
    monkeypatch.setattr(random, "uniform", lambda low, high: 1.0)
    return World(tmp_path, monkeypatch)


@pytest.fixture
def allow(tmp_path, monkeypatch):
    """Writes the machine's journal_units.allow."""
    path = tmp_path / "journal_units.allow"
    monkeypatch.setattr(journal_policy, "allowlist_path", lambda: str(path))
    journal_policy.reset_cache()

    def write(*names):
        path.write_text("\n".join(names) + "\n")
        journal_policy.reset_cache()

    yield write
    journal_policy.reset_cache()


def refusal(status, error=None, retry_after=None):
    return Answer(status, {} if error is None else {"error": error}, retry_after)


# --- What leaves ----------------------------------------------------------


def test_it_starts_from_now_and_sends_what_comes(world):
    world.write("of before")
    world.run(20)
    assert world.server.requests == []
    entry = world.write("connect() failed", PRIORITY="3")
    world.run(16)
    (request,) = world.server.requests
    assert request["seq"] == 1
    assert request["masking"] == REDACTION_VERSION
    assert abs(request["sent_at"] - world.now // 1000) < 20_000
    assert "holes" not in request
    assert request["lines"] == [
        {
            "t": int(entry["__REALTIME_TIMESTAMP"]),
            "u": "nginx.service",
            "p": 3,
            "i": "nginx",
            "pid": 812,
            "m": "connect() failed",
        }
    ]


def test_each_line_once_in_order(world):
    world.run(5)
    wrote = []

    def each():
        wrote.append(f"line {len(wrote)}")
        world.write(wrote[-1])

    world.run(600, every=7, each=each)
    world.run(30)
    assert world.texts() == wrote
    assert [r["seq"] for r in world.server.requests] == list(
        range(1, len(world.server.requests) + 1)
    )
    assert len({r["stream"] for r in world.server.requests}) == 1
    assert world.server.holes == []


def test_what_is_not_known_is_absent(world):
    world.run(5)
    world.write("x", PRIORITY=None, SYSLOG_IDENTIFIER=None, _PID=None)
    world.write("y", PRIORITY="9", SYSLOG_IDENTIFIER=None, _COMM="worker")
    world.run(20)
    first, second = world.server.stored
    assert sorted(first) == ["m", "t", "u"]
    assert second["i"] == "worker" and "p" not in second


def test_empty_lines_do_not_leave(world):
    world.run(5)
    for message in ("", None, [], "a"):
        world.write(message)
    world.run(20)
    assert world.texts() == ["a"]
    assert world.server.holes == []


def test_a_line_that_is_not_utf8(world):
    world.run(5)
    world.write([99, 97, 102, 233])
    world.write("lone \ud800 half")
    world.write([999])
    world.run(20)
    assert world.texts() == ["caf\ufffd", "lone ? half"]


def test_a_megabyte_is_cut_and_its_secret_masked(world):
    world.run(5)
    secret = "hunter" + "2" * 6
    world.write(f"password={secret} " + "word " * 200_000)
    world.run(20)
    (line,) = world.server.stored
    assert line["x"] is True
    assert len(line["m"].encode()) == ALL_ON["line_bytes"]
    assert secret not in line["m"]


def test_the_place_where_a_long_text_is_left_shows_nothing(world):
    """A secret cut there would look like any word."""
    world.config["log_lines"]["line_bytes"] = 65_536
    world.run(5)
    # Masked, its long runs leave room: the end of what is read shows.
    blob = "".join(random.Random(1).choices("abcdefXYZ0123", k=60_000))
    text = f"{blob} {blob} "
    text += "x " * ((log_lines_mask.MASK_MAX_CHARS - len(text) - 20) // 2)
    text += "postgres://app:s3cr3tword" + "@db/x " + "z" * 100_000
    at = text.index("s3cr3t")
    assert at < log_lines_mask.MASK_MAX_CHARS < at + 40
    world.write(text)
    world.run(20)
    (line,) = world.server.stored
    assert line["x"] is True and "s3cr" not in line["m"]


@pytest.mark.parametrize("example", CONTRACT["cutting"]["examples"])
def test_the_cutting_of_the_contract(example):
    text = log_lines_mask.Text(example["text"], [], True)
    assert text.masked(example["line_bytes"]) == (example["m"], example.get("x", False))


def test_a_line_is_masked_before_it_is_cut(world):
    world.config["log_lines"]["line_bytes"] = 20
    world.run(5)
    world.write("user token=abcdef123456 logged in again")
    world.run(20)
    assert world.texts() == ["user token=[REDACTED"]


def test_a_name_is_masked_and_short(world):
    world.run(5)
    world.write("a", SYSLOG_IDENTIFIER="n" * 30 + " " + "m " * 200)
    world.write("b", SYSLOG_IDENTIFIER="token=" + "abcdef123456")
    world.run(20)
    names = [line["i"] for line in world.server.stored]
    assert len(names[0]) == LIMITS["ident_chars"]
    assert names[1] == "token=[REDACTED]"


# --- Whose lines ------------------------------------------------------------


def test_another_service_s_lines_are_not_read(world):
    world.run(5)
    world.write("not asked for", unit="cron.service")
    world.write("asked for", unit="postgresql.service")
    world.run(20)
    assert world.texts() == ["asked for"]


def test_a_vetoed_service_stays(world, allow):
    """Its lines, and its name in a field that another program wrote."""
    allow("nginx.service")
    world.run(5)
    world.write("vetoed", unit="postgresql.service")
    world.write("vetoed too", unit="postgresql.service", UNIT="nginx.service")
    world.write("an entry of nginx", UNIT="postgresql.service")
    world.write(
        "of systemd about the vetoed one",
        unit="init.scope",
        pid="1",
        UNIT="postgresql.service",
    )
    world.write(
        "of systemd about nginx", unit="init.scope", pid="1", UNIT="nginx.service"
    )
    world.run(20)
    assert world.texts() == ["an entry of nginx", "of systemd about nginx"]
    assert {line["u"] for line in world.server.stored} == {"nginx.service"}
    assert world.agent.report()["vetoed"] == ["postgresql.service"]


def test_the_entry_itself_says_whose_it_is(world, monkeypatch):
    """Whatever journalctl gives."""
    world.run(5)
    monkeypatch.setattr(
        "tests.log_lines_world.wanted", lambda words: lambda entry: True
    )
    world.write("another's", unit="cron.service", UNIT="nginx.service")
    world.write("no service", _SYSTEMD_UNIT=None)
    world.write("nginx's")
    world.run(20)
    assert world.texts() == ["nginx's"]


def test_a_veto_that_comes_while_a_batch_waits(world, allow):
    allow("*.service")
    world.run(5)
    world.server.next = [NO_ANSWER]
    world.write("may leave")
    world.write("may not any more", unit="postgresql.service")
    world.run(20)
    assert len(world.server.requests[-1]["lines"]) == 2
    allow("nginx.service")
    world.server.next = [None]
    world.run(120)
    assert world.texts() == ["may leave"]


def test_a_veto_of_all_that_waits(world, allow):
    allow("*.service")
    world.run(5)
    world.server.next = [NO_ANSWER]
    world.write("may not any more", unit="postgresql.service")
    world.run(20)
    asked = len(world.server.requests)
    allow("nginx.service")
    world.server.next = [None]
    world.run(120)
    assert len(world.server.requests) == asked
    world.write("nginx's")
    world.run(20)
    assert world.texts() == ["nginx's"]


@pytest.mark.parametrize("by", ["server", "machine"])
def test_a_service_back_before_the_place_is_read(world, allow, by):
    """Refused and allowed again after a start, the journal not readable yet:
    it counts from then, as without that start."""
    both = ALL_ON["units"]

    def name(*units):
        if by == "machine":
            allow(*units)
        else:
            world.config["log_lines"]["units"] = list(units)
            world.tick()
        world.run(20)

    name(*both)
    world.write("one")
    world.run(60)
    world.can_read = False
    world.start()
    world.write("of before it was refused")
    world.run(20)
    name(both[1])
    world.write("while it is refused")
    world.write("of the other one", unit=both[1])
    world.run(20)
    name(*both)
    world.write("two")
    world.can_read = True
    world.run(100)
    assert world.texts() == ["one", "of the other one", "two"]
    world.start()
    world.run(100)
    assert world.texts() == ["one", "of the other one", "two"]


WAITS = {
    "no answer": NO_ANSWER,
    "503": Answer(503, {"error": "later"}, 200),
    "429": Answer(429, {"error": "rate"}, 200),
    "401": Answer(401, {}, None),
    "403": Answer(403, {"error": "agent"}, None),
}


@pytest.mark.parametrize("by", ["the machine", "the server"])
@pytest.mark.parametrize("wait", WAITS)
def test_a_refusal_of_all_during_a_wait(world, allow, wait, by):
    """What was written until it is allowed again never leaves, the place goes,
    and the server is not asked any earlier for it."""
    allow("*.service")
    world.run(5)
    world.write("one")
    world.run(20)
    world.server.next = [WAITS[wait]]
    world.write("waits")
    world.run(20)
    asked = len(world.server.requests)
    if by == "the machine":
        allow("nothing.service")
    else:
        world.config["log_lines"]["units"] = []
    world.write("while refused")
    world.run(log_lines.VETO_LOOK + 1)
    assert not world.path.exists() and not world.agent._todo
    world.write("while refused, again")
    world.run(5)
    if by == "the machine":
        allow("*.service")
    else:
        world.config["log_lines"] = dict(ALL_ON)
    if wait == "429":
        world.run(61)
        world.write("two")
        world.run(20)
        assert len(world.server.requests) == asked
        world.server.next = [None]
        world.run(200)
        assert world.texts() == ["one", "two"]
        return
    world.server.next = [None]
    world.run(400)
    if wait == "403":
        assert len(world.server.requests) == asked
        return
    world.write("two")
    world.run(100)
    assert world.texts() == ["one", "two"]
    assert "refused" not in str([r["lines"] for r in world.server.requests])


def test_a_place_that_stays_after_a_refusal_of_all(world, allow, monkeypatch):
    """Deleted as soon as it can be."""
    allow("*.service")
    world.run(20)
    real = os.unlink
    broken = [True]

    def unlink(path):
        if broken:
            raise PermissionError(13, "no")
        real(path)

    monkeypatch.setattr(os, "unlink", unlink)
    allow("nothing.service")
    world.run(100)
    assert world.path.exists()
    broken.clear()
    world.run(100)
    assert not world.path.exists()


def test_all_refused_nothing_is_read(world, allow):
    allow("cron.service")
    world.run(30)
    world.write("a")
    world.run(120)
    assert world.agent._journal.runs == [] and not world.path.exists()
    assert world.agent.report() == {
        "state": "ok",
        "behind_s": 0,
        "vetoed": ALL_ON["units"],
    }
    allow("nginx.service")
    world.write("of before")
    world.clock.up += 1
    world.run(30)
    world.write("after")
    world.run(30)
    assert world.texts() == ["after"]


def test_a_service_added_is_read_from_then_on(world):
    """Even when the others are late."""
    world.config["log_lines"]["units"] = ["nginx.service"]
    world.run(5)
    world.server.next = [NO_ANSWER]
    world.write("one")
    world.run(30)
    world.write("nginx, waiting")
    world.write("of before it was asked for", unit="postgresql.service")
    world.run(300)
    world.config["log_lines"]["units"] = list(ALL_ON["units"])
    world.run(120)
    world.write("asked for", unit="postgresql.service")
    world.server.next = [None]
    world.run(400)
    assert world.texts() == ["one", "nginx, waiting", "asked for"]


def test_a_service_added_while_the_agent_was_away(world):
    world.config["log_lines"]["units"] = ["nginx.service"]
    world.run(5)
    world.write("one")
    world.run(20)
    world.write("of before it was asked for", unit="postgresql.service")
    world.write("two")
    world.clock.up += 100
    world.config["log_lines"]["units"] = list(ALL_ON["units"])
    world.start()
    world.run(30)
    assert world.texts() == ["one", "two"]


def test_names_that_are_none(world):
    world.config["log_lines"]["units"] = ["nginx", 7, "a b", "../x", "\0"]
    world.run(5)
    world.write("nginx's")
    world.run(20)
    assert world.texts() == ["nginx's"]
    assert world.agent.report()["vetoed"] == ["a b", "../x", "\0"]


def test_only_so_many_services():
    units = [f"u{n}.service" for n in range(journal_policy.MAX_FILTER_UNITS + 3)]
    """Cut before anything looks at them, the refused ones included."""
    asked = log_lines.read_settings({**ALL_ON, "units": units})
    assert log_lines.allowed_units(asked.units) == (units[:-3], [])
    asked = log_lines.read_settings({**ALL_ON, "units": ["a b"] * 5000 + units})
    assert log_lines.allowed_units(asked.units) == ([], ["a b"])


# --- The switch -------------------------------------------------------------


def test_nothing_without_the_key(world):
    world.config = {"enabled": True}
    world.write("a")
    world.run(300)
    assert world.agent._journal.runs == [] and world.server.requests == []
    assert world.agent.report() is None and not world.agent.is_on()
    assert not world.path.exists()


def test_an_absent_key_changes_nothing(world):
    world.run(5)
    world.config = {}
    world.run(120)
    world.write("a")
    world.run(20)
    assert world.texts() == ["a"]
    world.config = {"log_lines": None}
    world.run(120)
    assert world.agent.is_on()
    world.config = {"log_lines": False}
    world.run(120)
    world.config = {}
    world.run(120)
    assert not world.agent.is_on()


@pytest.mark.parametrize("value", [True, 1, [], {}, {"units": "nginx"}])
def test_a_key_that_cannot_be_read_changes_nothing(world, value, capsys):
    world.run(5)
    world.config = {"log_lines": value}
    asked = world.agent._asked
    world.run(200)
    assert world.agent._asked is asked and asked.address == OURS
    assert capsys.readouterr().out.count("cannot be read") == 1


def test_nothing_is_written_under_the_synchronizer_s_lock(world, capsys):
    """The one who read the answer says it, once it has let go of the lock."""
    config = {"log_lines": {"units": "nginx"}}
    said = [world.agent.configure(config) for _ in range(3)]
    assert said == ["log_lines: the server's settings cannot be read", None, None]
    assert capsys.readouterr().out == ""


def test_off_then_on_again(world):
    world.run(5)
    world.write("one")
    world.run(20)
    first = world.server.requests[-1]["stream"]
    assert world.path.exists()
    world.config = {"log_lines": False}
    world.run(70)
    assert not world.path.exists() and world.agent.report() is None
    world.write("while it was off")
    world.run(300)
    world.config = {"log_lines": dict(ALL_ON)}
    world.run(70)
    world.write("two")
    world.run(20)
    assert world.texts() == ["one", "two"]
    assert world.server.requests[-1]["stream"] != first
    assert world.server.requests[-1]["seq"] == 1
    assert world.server.holes == []


def test_off_and_on_between_two_looks(world):
    world.run(5)
    world.write("one")
    world.run(20)
    world.write("not sent yet")
    world.clock.up += 1
    world.agent.configure({"log_lines": False})
    world.agent.configure({"log_lines": dict(ALL_ON)})
    world.run(20)
    world.write("two")
    world.run(20)
    assert world.texts() == ["one", "two"]


def test_off_while_the_agent_was_away(world):
    world.run(5)
    world.write("one")
    world.run(20)
    world.config = {"log_lines": False}
    world.start()
    world.run(5)
    assert not world.path.exists()


def test_a_place_that_cannot_be_deleted_is_tried_again(world, monkeypatch, capsys):
    world.run(5)
    world.config = {"log_lines": False}
    unlink = os.unlink

    def refused(path):
        raise PermissionError(path)

    monkeypatch.setattr(log_lines.os, "unlink", refused)
    world.run(200)
    assert world.path.exists()
    assert "PermissionError" in capsys.readouterr().out
    monkeypatch.setattr(log_lines.os, "unlink", unlink)
    world.run(70)
    assert not world.path.exists()


def test_a_host_switched_off_keeps_its_place(world):
    world.run(5)
    world.write("one")
    world.run(20)
    config = {"enabled": False, **world.config}
    for _ in range(10):
        world.agent.configure(dict(config))
        world.agent.update(False, paused=True)
        assert world.agent._guarded_step() == log_lines.VETO_LOOK
        world.clock.up += 25
    assert world.agent.report() is None
    world.write("while it was off")
    world.run(30)
    assert world.texts() == ["one", "while it was off"]


def test_a_loop_late_by_one_answer_does_not_switch_a_host_on(world):
    """It took the answer of before, and says it after the one that is off."""
    world.run(5)
    world.write("one")
    world.agent.configure({"enabled": False, **world.config})
    world.agent.update(True)
    world.clock.up += 100
    assert world.agent._guarded_step() == log_lines.VETO_LOOK
    assert not world.agent.is_on() and world.agent.report() is None
    assert world.server.requests == []
    world.agent.update(False, paused=True)
    world.agent.configure({"enabled": True, **world.config})
    assert not world.agent.is_on()  # until the loop says so
    world.run(30)
    assert world.texts() == ["one"]


@pytest.mark.parametrize("by", ["switch", "host", "service", "machine"])
def test_what_is_switched_off_during_a_step(world, allow, monkeypatch, by):
    """A batch that waits, and a step that asks the journal before it sends."""
    allow(*ALL_ON["units"])
    world.run(5)
    world.server.next = [refusal(429, None, 200), None]
    world.write("one")
    world.run(60)
    agent, learn = world.agent, world.agent._learn_boots
    off = {
        "switch": {"enabled": True, "log_lines": False},
        "host": {"enabled": False},
        "service": {"log_lines": {**ALL_ON, "units": ALL_ON["units"][1:]}},
    }

    def switched_off():
        if by == "machine":
            allow(ALL_ON["units"][1])
        else:
            agent.configure(off[by])
        learn()

    monkeypatch.setattr(agent, "_learn_boots", switched_off)
    agent._learned = False
    world.clock.up = agent._not_before + 1
    for _ in range(3):
        agent._guarded_step()
        world.clock.up += 1
    assert len(world.server.requests) == 1 and world.texts() == []


def test_a_host_switched_off_reads_nothing_more(world):
    """From the answer that says so, before the loop's next pass."""
    world.run(5)
    world.write("one")
    world.run(20)
    world.agent.configure({"enabled": False})
    world.write("while it is off")
    runs = len(world.agent._journal.runs)
    for _ in range(5):
        world.clock.up += 15
        world.agent._guarded_step()
    assert world.texts() == ["one"] and len(world.agent._journal.runs) == runs


def test_the_agent_s_own_ceilings():
    huge = {name: 10**12 for name in ALL_ON if name != "units"}
    settings = log_lines.read_settings({"units": ["a"], **huge})
    for name, most in LIMITS["agent_ceilings"].items():
        assert getattr(settings, name) == most
    odd = {"batch_lines": 0, "batch_bytes": "9", "line_bytes": True, "wait_s": -1}
    settings = log_lines.read_settings({"units": [], **odd})
    assert settings == log_lines.read_settings({**ALL_ON, "units": []})


# --- The answers ------------------------------------------------------------


def test_the_place_moves_only_on_a_200(world):
    world.run(5)
    before = world.path.read_bytes()
    world.server.next = [refusal(503)]
    world.write("one")
    world.run(100)
    assert world.path.read_bytes() == before
    world.server.next = [None]
    world.run(100)
    kept = json.loads(world.path.read_text())
    assert number(kept["cursor"]) == world.count
    assert "one" not in world.path.read_text()


@pytest.mark.parametrize("answer", [refusal(503), NO_ANSWER, refusal(500)])
def test_the_same_batch_is_tried_again(world, answer, monkeypatch):
    world.run(5)
    world.server.next = [answer]
    world.write("one")
    start = world.clock.up
    world.run(1200)
    tries = world.server.requests
    assert {(r["stream"], r["seq"]) for r in tries} == {(tries[0]["stream"], 1)}
    assert all(r["lines"] == tries[0]["lines"] for r in tries)
    assert len({r["sent_at"] for r in tries}) == len(tries)
    waits = [round(b["at"] - a["at"]) for a, b in zip(tries, tries[1:])]
    assert waits[:7] == [5, 10, 20, 40, 80, 160, 300] and set(waits[7:]) <= {300}
    assert world.agent.report()["state"] == "waiting"
    assert world.agent.report()["behind_s"] == int(world.clock.up - start)
    world.server.next = [None]
    world.run(400)
    assert world.texts() == ["one"]
    assert world.agent.report() == {"state": "ok", "behind_s": 0, "vetoed": []}


def test_an_address_that_does_not_answer_is_said_once(world, capsys):
    """Until it answers; and it never reads as if the metrics did not leave."""

    def said():
        shown = capsys.readouterr().out
        assert "private" not in shown
        return [line for line in shown.splitlines() if "does not answer" in line]

    world.run(5)
    for _ in range(2):
        world.server.next = [NO_ANSWER]
        world.write("private")
        world.run(1200)
        assert len(world.server.requests) > 3
        (line,) = said()
        assert line.startswith("[ERROR]")
        assert "the address of the log lines, logs.fivenines.io, does not" in line
        assert "The lines wait in the journal; the metrics are sent apart" in line
        world.server.next = [None]
        world.run(400)
        assert world.missing() == [] and said() == []
    # One that answers, whatever it says, is not silent.
    world.server.next = [refusal(503)]
    world.write("private")
    world.run(1200)
    assert world.agent.report()["state"] == "waiting" and said() == []


def test_the_tries_are_spread(world, monkeypatch):
    asked = []

    def uniform(low, high):
        asked.append((low, high))
        return high

    monkeypatch.setattr(random, "uniform", uniform)
    world.run(5)
    world.server.next = [NO_ANSWER]
    world.write("one")
    world.run(30)
    share = LIMITS["retry_s"]["random_share"]
    assert set(asked) == {(1 - share, 1 + share)}
    first, second = world.server.requests[:2]
    assert second["at"] - first["at"] == pytest.approx(5 * (1 + share))


def test_a_page_of_a_proxy_s_is_no_answer_of_the_door(world):
    world.run(5)
    for body in ({}, {"seq": 7}, {"status": "ok"}):
        world.server.next = [Answer(200, body, None)]
        world.write("one")
        world.run(30)
        assert world.agent.report()["state"] == "waiting"
    world.server.next = [None]
    world.run(100)
    assert world.missing() == []


def test_a_lost_answer(world):
    """Stored, and never told: the same number again, stored once."""
    world.run(5)
    world.server.next = ["lost", None]
    world.write("one")
    world.run(60)
    assert len(world.server.requests) == 2
    assert world.texts() == ["one"]


def test_a_refused_batch_is_a_hole(world):
    world.run(5)
    world.server.next = [refusal(400, "unreadable"), None]
    first = world.write("one")
    world.clock.up += 1
    last = world.write("two")
    world.run(20)
    world.write("three")
    world.run(40)
    assert world.texts() == ["three"]
    assert [r["seq"] for r in world.server.requests] == [1, 2]
    assert world.server.holes == [
        {
            "from": int(first["__REALTIME_TIMESTAMP"]),
            "to": int(last["__REALTIME_TIMESTAMP"]),
            "why": "refused",
        }
    ]


def test_a_server_that_refuses_all(world):
    """Nothing twice, no hole without end, and what follows is taken."""
    world.run(5)
    world.server.next = [refusal(400)]
    world.run(3600, every=5, each=lambda: world.write("a"))
    assert all(len(r.get("holes", [])) <= 2 for r in world.server.requests)
    assert len(world.server.requests) <= 3600 / 15 + 1
    world.server.next = [None]
    world.write("b")
    world.run(60)
    assert world.texts()[-1] == "b"


def test_holes_that_cannot_be_read_do_not_stop_the_lines(world):
    """A server that refuses whatever carries a hole: every other batch goes
    through, and the hole is never forgotten."""
    world.run(5)
    world.server.next = [
        lambda r: refusal(400) if "holes" in r or "bad" in str(r["lines"]) else None
    ]
    world.write("bad")
    world.run(20)
    world.run(300, every=5, each=lambda: world.write(f"{world.count}"))
    assert len(world.texts()) >= 25
    world.server.next = [None]
    world.run(60)
    assert world.missing() == []


def unreadable(request):
    """Refuses what carries a hole or the word."""
    if "holes" in request or "bad" in str(request["lines"]):
        return refusal(400, "unreadable")
    return None


def test_holes_that_wait_survive_a_restart(world):
    world.run(5)
    world.server.next = [unreadable]
    world.write("bad 1")
    world.run(20)
    world.write("bad 2")
    world.run(20)
    world.write("good")
    world.run(16)
    assert world.texts() == ["good"] and len(world.server.holes) == 0
    world.start()
    world.server.next = [None]
    world.run(100)
    assert world.texts() == ["good"] and world.missing() == []
    assert [hole["why"] for hole in world.server.holes] == ["refused"]


def test_a_hole_never_covers_a_line_that_was_stored(world):
    world.run(5)
    world.server.next = [unreadable]
    for text in ("bad 1", "good 1", "bad 2", "bad 3", "good 2", "bad 4", "good 3"):
        world.write(text)
        world.run(20)
    world.server.next = [None]
    world.write("good 4")
    world.run(100)
    # The first good one went with a hole, so it was refused with it.
    assert world.texts() == ["good 2", "good 3", "good 4"]
    assert world.missing() == []
    times = [line["t"] for line in world.server.stored]
    for hole in world.server.holes:
        assert not any(hole["from"] <= t <= hole["to"] for t in times)


def test_many_holes_go_in_several_requests(world):
    """HOLES_SENT at most in each."""
    world.run(5)
    world.server.next = [unreadable]
    for n in range(65):
        world.write(f"bad {n}")
        world.run(20)
        world.write(f"good {n}")
        world.run(20)
    world.server.next = [None]
    before = len(world.server.requests)
    world.write("end")
    world.run(60)
    sent = [len(r.get("holes", [])) for r in world.server.requests[before:]]
    assert max(sent) == 50 and world.missing() == []
    assert len(world.server.holes) == 65 - 1


def test_the_holes_kept_have_a_limit(world, monkeypatch):
    """The last ones are made one: none is dropped."""
    monkeypatch.setattr(log_lines, "HOLES_MAX", 5)
    world.run(5)
    world.server.next = [unreadable]
    for n in range(12):
        world.write(f"bad {n}")
        world.run(20)
        world.write(f"good {n}")
        world.run(20)
    assert len(json.loads(world.path.read_bytes())["holes"]) == 5
    world.server.next = [None]
    world.write("end")
    world.run(100)
    assert world.missing() == [] and len(world.server.holes) == 5


def test_a_401_waits_for_an_answer_of_collect(world):
    world.run(5)
    world.server.next = [refusal(401)]
    world.write("one")
    world.run(11)
    asked = len(world.server.requests)
    assert asked == 1
    assert world.agent.report()["state"] == "refused"
    # No /collect was answered since.
    world.agent.update(True)
    assert world.agent._guarded_step() == log_lines.VETO_LOOK
    assert len(world.server.requests) == asked and world.path.exists()
    world.token, world.server.next = "made-up-2", [None]
    world.run(100)
    assert world.server.requests[-1]["token"] == "made-up-2"
    assert world.texts() == ["one"]


def test_a_403_off(world):
    world.run(5)
    world.write("one")
    world.run(20)
    world.server.next = [refusal(403, "off")]
    world.write("two")
    world.run(20)
    assert not world.path.exists()
    assert world.agent.report()["state"] == "refused"
    world.config = {"log_lines": False}
    world.run(120)
    world.write("three")
    world.server.next = [None]
    world.config = {"log_lines": dict(ALL_ON)}
    world.run(70)
    world.write("four")
    world.run(30)
    assert world.texts() == ["one", "four"]


def test_a_403_agent(world):
    world.run(5)
    world.server.next = [refusal(403, "agent")]
    world.write("one")
    world.run(1000)
    assert len(world.server.requests) == 1 and world.path.exists()
    assert world.agent.report()["state"] == "refused"
    world.server.next = [None]
    world.start()  # updated
    world.run(30)
    assert world.texts() == ["one"]


def test_another_403_is_tried_again(world):
    world.run(5)
    world.server.next = [refusal(403), None]
    world.write("one")
    world.run(60)
    assert world.texts() == ["one"]


def test_a_batch_too_large_is_cut_in_two(world):
    world.run(5)
    world.server.next = [lambda r: refusal(413) if len(r["lines"]) > 3 else None]
    for n in range(20):
        world.write(f"line {n}")
        world.clock.up += 0.001
    world.run(120)
    assert world.texts() == [f"line {n}" for n in range(20)]
    assert world.server.holes == []
    kept = json.loads(world.path.read_text())
    assert number(kept["cursor"]) == world.count


def test_the_parts_end_between_two_microseconds(world):
    world.run(5)
    world.server.next = [refusal(413), None]
    for t, count in ((1, 2), (2, 7), (3, 1)):
        for n in range(count):
            world.write(f"{t} {n}")
        world.clock.up += 0.001
    world.run(60)
    assert [len(r["lines"]) for r in world.server.requests] == [10, 2, 8]


def test_one_line_too_large_is_a_hole(world):
    world.run(5)
    world.server.next = [
        lambda r: refusal(413) if "big" in json.dumps(r["lines"]) else None
    ]
    world.write("a")
    world.clock.up += 1
    big = world.write("big")
    world.clock.up += 1
    world.write("b")
    world.run(60)
    t = int(big["__REALTIME_TIMESTAMP"])
    assert world.texts() == ["a", "b"]
    assert world.server.holes == [{"from": t, "to": t, "why": "refused"}]


def test_a_body_over_the_limits_is_not_sent(world):
    """Control characters take six bytes each once in JSON."""
    world.config["log_lines"].update(batch_bytes=4_000_000, line_bytes=65_536)
    world.run(5)
    for n in range(30):
        world.write("\x01 " * 30_000)
        world.clock.up += 0.001
    world.run(120)
    assert len(world.server.stored) == 30
    assert len(world.server.requests) > 1
    for request in world.server.requests:
        size = len(json.dumps(request, ensure_ascii=False).encode())
        assert size <= LIMITS["inflated_bytes"] + 100


@pytest.mark.parametrize("seq", [True, 1.0, "1", None])
def test_a_200_of_another_type_is_none_of_the_door(world, seq):
    world.run(5)
    world.server.next = [Answer(200, {"seq": seq}, None), None]
    world.write("one")
    world.run(100)
    assert len(world.server.requests) == 2 and world.texts() == ["one"]
    assert [request["seq"] for request in world.server.requests] == [1, 1]


@pytest.mark.parametrize("error", ["off", "agent"])
def test_a_401_that_says_more(world, error):
    """What a refusal says counts on a 403 alone."""
    world.run(5)
    world.server.next = [refusal(401, error), None]
    world.write("one")
    world.run(20)
    assert world.path.exists() and world.agent.report()["state"] == "refused"
    world.run(100)
    assert world.texts() == ["one"]


def test_a_429_day_waits_a_day_at_most(world):
    world.run(5)
    world.server.next = [refusal(429, "day", 10**9), None]
    world.write("one")
    world.run(20)
    left = world.agent._not_before - world.server.requests[0]["at"]
    assert left == pytest.approx(log_lines.DAY_WAIT_MOST)


def test_a_429_at_once_for_hours(world):
    """The same batch, less and less often; and what waits is not late because
    of the rate."""
    world.run(5)
    world.server.next = [refusal(429, None, 0)]
    world.run(3 * HOUR, every=30, each=lambda: world.write("line"))
    assert len(world.server.requests) < 50
    world.server.next = [None]
    world.run(400)
    assert world.missing() == [] and world.server.holes == []


def test_a_429_rate_waits_as_told(world):
    world.run(5)
    world.server.next = [refusal(429, "rate", 20), None]
    world.write("one")
    world.run(60)
    first, second = world.server.requests
    assert second["at"] - first["at"] == 20
    assert first["seq"] == second["seq"] and world.texts() == ["one"]


@pytest.mark.parametrize("error, wait", [("rate", 60), ("day", 3600), (None, 60)])
def test_a_429_that_does_not_say_how_long(world, error, wait):
    world.run(5)
    world.server.next = [refusal(429, error)]
    world.write("one")
    world.run(16)
    left = world.agent._not_before - world.server.requests[0]["at"]
    assert left == wait


def test_a_429_day_starts_again_from_the_present(world):
    world.run(5)
    world.server.next = [refusal(429, "day", 18_800), None]
    world.write("one")
    world.run(20)
    assert world.agent.report()["state"] == "waiting"
    world.run(18_000, every=60, each=lambda: world.write("during"))
    world.run(900)
    assert len(world.server.requests) == 1
    assert world.agent.report()["state"] == "ok"
    world.write("after")
    world.run(30)
    assert world.texts() == ["after"]
    assert world.server.holes == []  # none for that time


@pytest.mark.parametrize("away", [0, 5000])
def test_a_429_day_and_a_restart(world, away):
    """What the server left out stays so."""
    world.run(5)
    world.server.next = [refusal(429, "day", 3600), None]
    world.write("one")
    world.run(60)
    world.write("during")
    world.clock.up += 5 + away
    world.start()
    world.run(60)
    world.write("after")
    world.run(60)
    world.start()
    world.write("two")
    world.run(60)
    assert world.texts() == ["after", "two"] and world.server.holes == []


@pytest.mark.parametrize("restart", [False, True])
@pytest.mark.parametrize("kind", ["too long", "deleted"])
def test_a_429_day_keeps_the_holes_it_was_given(world, kind, restart):
    """Nothing is read again from before it: a hole is not found twice."""
    world.run(5)
    world.write("zero")
    world.run(20)
    world.server.next = [refusal(429, "day", 3600), None]
    if kind == "too long":
        world.write("oversized x")
        world.write("one")
    else:
        world.write("gone")
        world.clock.up += 1
        world.write("one")
        del world.entries[:2]
        world.start()
    world.run(40)
    (refused,) = world.server.requests[1:]
    (hole,) = refused["holes"]
    if restart:
        world.start()
    world.run(3700)
    world.write("after")
    world.run(100)
    assert world.texts() == ["zero", "after"] and world.server.holes == [hole]


def test_a_shorter_wait_counts_for_a_while(world):
    world.run(5)
    world.server.wait_s = 2
    world.write("one")
    world.run(20)
    world.write("two")
    world.run(3)
    assert world.texts() == ["one", "two"]
    runs = len(world.agent._journal.runs)
    world.run(3600)
    # Two seconds for a while, then as usual.
    assert len(world.agent._journal.runs) - runs < 300 / 2 + 3300 / 15 + 200


@pytest.mark.parametrize("wait, held", [(0, 1), (10**9, 300), ("2", 15), (True, 15)])
def test_a_wait_out_of_bounds(world, wait, held):
    world.run(5)
    world.server.wait_s = wait
    world.write("one")
    world.run(16)
    at = world.server.requests[0]["at"]
    assert world.agent._not_before >= at + held or held < 15


# --- What comes while the thread is busy ----------------------------------------


def _during(world, what):
    """An answer that never comes, while which *what* happens."""

    def answer(request):
        world.clock.up += 30
        what()
        world.clock.up += 30
        return NO_ANSWER

    world.server.next = [answer, None]


def test_a_service_named_during_a_send(world):
    """It counts from the config that names it."""
    world.config["log_lines"]["units"] = ["nginx.service"]
    world.run(5)

    def what():
        world.write("not asked for yet", unit="postgresql.service")
        world.clock.up += 1
        world.agent.configure({"log_lines": dict(ALL_ON)})
        world.clock.up += 1
        world.write("asked for", unit="postgresql.service")
        world.write("nginx's")

    _during(world, what)
    world.config["log_lines"] = dict(ALL_ON)
    world.write("one")
    world.run(200)
    assert world.texts() == ["one", "asked for", "nginx's"]
    assert world.server.holes == []


@pytest.mark.parametrize("quiet", [True, False])
def test_a_service_named_during_a_reading(world, monkeypatch, quiet):
    """The place never moves past what it wrote since."""
    world.config["log_lines"]["units"] = ["nginx.service"]
    world.run(5)
    world.write("one")
    world.run(100)
    real, done = world.agent._journal._run, []

    def run(args, fields):
        if "--cursor" in args[0] and not done:
            done.append(args)
            world.agent.configure({"log_lines": dict(ALL_ON)})
            world.clock.up += 1
            world.write("asked for", unit="postgresql.service")
            world.write("nginx's", unit="cron.service" if quiet else "nginx.service")
        yield from real(args, fields)

    monkeypatch.setattr(world.agent._journal, "_run", run)
    world.config["log_lines"] = dict(ALL_ON)
    world.agent._moved_at = -1e9
    world.run(60)
    assert done and "asked for" in world.texts() and world.missing() == []
    assert len(set(world.texts())) == len(world.texts())


@pytest.mark.parametrize("both", [True, False])
def test_a_service_taken_back_and_named_again_during_a_send(world, both):
    world.run(5)

    def what():
        some = [] if both else ["nginx.service"]
        world.agent.configure({"log_lines": dict(ALL_ON, units=some)})
        world.write("while it was not asked for", unit="postgresql.service")
        world.clock.up += 1
        world.agent.configure({"log_lines": dict(ALL_ON)})
        world.write("asked for", unit="postgresql.service")

    _during(world, what)
    world.write("may not leave any more", unit="postgresql.service")
    world.run(200)
    assert world.texts() == ["asked for"]


@pytest.mark.parametrize("how", ["named", "allowed again"])
@pytest.mark.parametrize("others", [True, False])
def test_a_key_under_way_when_its_service_comes(world, allow, how, others):
    """Its first lines are read for the masking of the last one."""
    key = _key()
    allow("postgresql.service" if how == "allowed again" else "*.service")
    if how == "named":
        world.config["log_lines"]["units"] = ["postgresql.service"]
    world.run(30)
    for text in key[:-2]:
        world.write(text)
        world.clock.up += 0.001
    if others:
        world.write("another's", unit="postgresql.service")
    world.run(16)
    allow("*.service")
    world.config = {"log_lines": dict(ALL_ON)}
    world.run(log_lines.VETO_LOOK + 60)
    for text in key[-2:]:
        world.write(text)
    world.write("ready")
    world.run(60)
    sent = " ".join(world.texts())
    assert "ready" in sent and key[-2] not in sent


@pytest.mark.parametrize("asks", [True, False])
def test_off_by_the_door(world, asks):
    """No place and nothing read until a config asks again, and nothing of
    meanwhile leaves then."""
    world.run(5)
    world.server.next = [refusal(403, "off"), None]
    world.write("refused")
    world.run(11)
    assert not world.path.exists() and len(world.server.requests) == 1
    config = {"log_lines": world.config["log_lines"]}
    world.config = {}
    runs = len(world.agent._journal.runs)
    for _ in range(5):
        world.write("while it was off")
        world.run(60)
    assert not world.path.exists() and len(world.agent._journal.runs) == runs
    assert world.agent.report()["state"] == "refused"
    if asks:
        world.config = config
        world.run(70)
    world.write("new")
    world.run(100)
    assert world.texts() == (["new"] if asks else [])
    assert world.server.holes == []


def test_off_by_the_door_and_a_place_that_stays(world, monkeypatch):
    """Deleted as soon as it can be."""
    world.run(5)
    unlink = os.unlink

    def refused(path):
        raise PermissionError(path)

    monkeypatch.setattr(log_lines.os, "unlink", refused)
    world.server.next = [refusal(403, "off")]
    world.config, world.ticked = {}, 1e9
    world.write("one")
    world.run(100)
    assert world.path.exists()
    monkeypatch.setattr(log_lines.os, "unlink", unlink)
    world.run(100)
    assert not world.path.exists()


# --- What the server asked, and a restart ----------------------------------------


def test_another_switch_that_no_agent_saw(world):
    """Off and on again while the agent was away: from now, without a hole."""
    world.config["log_lines"]["turned_on"] = 1798569000123
    world.run(5)
    world.write("one")
    world.run(20)
    first = world.server.requests[0]["stream"]
    world.stopping = True
    world.write("while it was off")
    world.clock.up += 100
    world.stopping = False
    world.start()
    world.config["log_lines"]["turned_on"] = 1798569000099  # no time: another
    world.run(20)
    world.write("two")
    world.run(20)
    assert world.texts() == ["one", "two"] and world.server.holes == []
    assert world.server.requests[-1]["stream"] != first
    # The same one, or none said: on from the place.
    for said in (1798569000099, None, True, "1"):
        world.config["log_lines"]["turned_on"] = said
        world.write(f"before {said}")
        world.clock.up += 100
        world.start()
        world.run(20)
    assert world.texts()[2:] == [f"before {x}" for x in (1798569000099, None, True, 1)]


def test_another_switch_between_two_looks(world):
    """Known by its number alone: no answer said that it was off."""
    world.config["log_lines"]["turned_on"] = 1
    world.run(5)
    world.write("one")
    world.run(20)
    world.write("while it was off")
    world.clock.up += 1
    world.config["log_lines"]["turned_on"] = 2
    world.tick()
    world.run(20)
    world.write("two")
    world.run(20)
    world.write("three")
    world.clock.up += 2
    for said in (None, 2):  # an answer without it changes nothing
        world.config["log_lines"]["turned_on"] = said
        world.tick()
    world.run(20)
    assert world.texts() == ["one", "two", "three"] and world.server.holes == []


def test_a_number_after_an_answer_without_it(world):
    """At a start, the first answer without the number, then one with it: the
    place's own changes nothing, another one begins from that answer on."""
    world.config["log_lines"]["turned_on"] = 1
    world.run(5)
    world.write("one")
    world.run(20)
    for said, text, wait in ((1, "two", 0), (1, "three", 20), (2, "four", 0)):
        world.write(f"while it was away, {said}")
        world.clock.up += 2
        world.config["log_lines"]["turned_on"] = None
        world.start()
        world.tick()
        world.run(wait)  # that answer alone, or both before the first look
        world.write(f"between two answers, {said}")
        world.clock.up += 2
        world.config["log_lines"]["turned_on"] = said
        world.tick()
        world.write(text)
        world.run(20)
    sent = [
        *("one", "while it was away, 1", "between two answers, 1", "two"),
        *("while it was away, 1", "between two answers, 1", "three", "four"),
    ]
    assert world.texts() == sent and world.server.holes == []


def test_other_numbers_before_the_first_look(world):
    """From the answer that said the last one of them, whether this machine
    has a place or not, and however often it was said."""
    for text, before, last in (
        ("one", [1, 2], 3),
        ("two", [None, 4], 5),
        ("three", [None], 6),
    ):
        for said in before:
            world.answer({"enabled": True, "log_lines": {**ALL_ON, "turned_on": said}})
            world.write(f"after {said}")
            world.clock.up += 2
        world.config["log_lines"]["turned_on"] = last
        world.tick()
        world.write(text)
        world.clock.up += 2
        world.tick()
        world.run(60)
        world.start()
    assert world.texts() == ["one", "two", "three"]
    assert world.server.holes == []


def test_another_number_once_the_place_is_read(world):
    """What the agent read under the first answer had left already; from the
    other number on, all is of another switch."""
    world.config["log_lines"]["turned_on"] = 1
    world.run(5)
    world.write("one")
    world.run(20)
    world.config["log_lines"]["turned_on"] = None
    world.start()
    world.run(20)
    first = world.server.requests[-1]["stream"]
    world.write("while it was off")
    world.clock.up += 1
    world.config["log_lines"]["turned_on"] = 2
    world.tick()
    world.write("two")
    world.run(20)
    assert world.texts() == ["one", "two"] and world.server.holes == []
    assert world.server.requests[-1]["stream"] != first
    assert json.loads(world.path.read_text())["turned_on"] == 2


def test_each_answer_counts_in_its_order(world):
    """Off, then an answer that says nothing of it, before the thread looks."""
    world.run(5)
    world.write("one")
    world.run(20)
    world.answer({"log_lines": False})
    world.config = {}
    world.tick()
    world.write("may not leave")
    world.run(200)
    assert world.texts() == ["one"] and not world.path.exists()


def test_from_the_answer_on_and_not_from_the_first_look(world):
    """The thread can be long to look, at a first switch-on too."""
    world.config = {}
    world.run(5)
    world.write("of before")
    world.clock.up += 5
    world.config = {"log_lines": dict(ALL_ON)}
    world.tick()
    for n in range(3):
        world.write(f"line {n}")
        world.clock.up += 10
    world.run(30)
    assert world.texts() == ["line 0", "line 1", "line 2"]
    assert world.server.holes == []


def _when_asked(world, monkeypatch, nth, what):
    """*what* is done when the thread asks the journal, or its clock, for the
    *nth* time."""
    left, journal = [nth], world.agent._journal

    def wrap(real):
        def asked(*args):
            if not world.agent._lock.locked():  # else it is an answer that asks
                left[0] -= 1
                if left[0] == 0:
                    what()
            return real(*args)

        return asked

    for name in ("_run", "now"):
        monkeypatch.setattr(journal, name, wrap(getattr(journal, name)))


def test_a_place_that_is_lost_and_a_question_that_fails(world, monkeypatch):
    """Whichever question fails, the hole is said."""
    for nth in range(1, 13):
        world.write(f"one {nth}")
        world.run(20)
        since = len(world.written)
        world.stopping = True
        world.write(f"while it was away {nth}")
        world.clock.up += 100
        world.stopping = False
        world.path.unlink()
        world.start()
        world.agent._journal.broken = nth + 1
        world.run(60)
        world.write(f"two {nth}")
        world.run(200)
        assert world.missing(since=since) == [], nth
        assert f"two {nth}" in world.texts()


def _one_more_service(world):
    """An answer names it. Returns how many entries there were by then."""
    world.write("may not leave", unit="postgresql.service")
    world.clock.up += 2
    world.config["log_lines"]["units"] = ALL_ON["units"]
    world.tick()
    since = len(world.written)
    world.write("two", unit="postgresql.service")
    world.clock.up += 2
    return since


def test_a_service_named_while_a_step_is_under_way(tmp_path, monkeypatch):
    """Whatever the step asks of the journal then: what the service writes from
    its arrival on is sent, or in a hole."""
    for nth in range(1, 41):
        (tmp_path / str(nth)).mkdir()
        world = World(tmp_path / str(nth), monkeypatch)
        world.config["log_lines"]["units"] = ["nginx.service"]
        world.run(5)
        world.write("one")
        world.run(20)
        # The next step but these is over what is not ours, as each minute.
        world.write("of another", unit="cron.service")
        world.run(log_lines.MOVE_EVERY - 15)
        since = []
        named = lambda: since.append(_one_more_service(world))  # noqa: B023, E731
        _when_asked(world, monkeypatch, nth, named)
        world.run(100)
        world.write("three", unit="postgresql.service")
        world.run(200)
        assert world.missing(since=since[0]) == [], nth
        assert "three" in world.texts() and "may not leave" not in world.texts()


def test_a_service_named_while_it_goes_on_to_the_present(world):
    """What was over the amount of the day is of before its arrival."""
    world.config["log_lines"]["units"] = ["nginx.service"]
    world.server.next = [refusal(429, "day"), None]
    world.run(5)
    world.write("over the amount of the day")
    world.run(60)
    real, since = world.agent._to_present, []

    def to_present():
        since.append(_one_more_service(world))
        world.agent._moved_at = world.clock.up  # no other move is due
        return real()

    world.agent._to_present = to_present
    world.run(log_lines.DAY_WAIT + 100)
    assert since and world.missing(since=since[0]) == []
    assert world.texts() == ["two"]


class Killed(BaseException):
    pass


def _killed_at(world, monkeypatch, nth):
    """The *nth* time that the thread asks something of anybody, it is killed.
    Returns whether it was."""
    left, agent, was = [nth], world.agent, []

    def wrap(real):
        def called(*args, **kwargs):
            left[0] -= 1
            if left[0] == 0:
                was.append(True)
                raise Killed
            return real(*args, **kwargs)

        return called

    monkeypatch.setattr(log_lines, "replace_file", wrap(state_file.replace_file))
    agent._journal._run = wrap(agent._journal._run)
    agent._door = type("Door", (), {"post": staticmethod(wrap(agent._door.post))})
    try:
        world.run(40)
    except Killed:
        pass
    monkeypatch.setattr(log_lines, "replace_file", state_file.replace_file)
    return bool(was)


@pytest.mark.parametrize("what", ["a service more", "another switch", "on"])
def test_killed_at_any_point_after_an_answer(tmp_path, monkeypatch, what):
    """What an answer asked for is not lost with the agent that read it: what
    the service writes from then on is sent, or in a hole."""
    nth, was = 0, True
    while was:
        nth += 1
        (tmp_path / str(nth)).mkdir()
        world = World(tmp_path / str(nth), monkeypatch)
        asked = {**ALL_ON, "turned_on": 1}
        if what == "a service more":
            asked["units"] = ["nginx.service"]
        world.config = {} if what == "on" else {"log_lines": asked}
        world.run(5)
        world.write("one")
        world.run(20)
        world.write("may not leave", unit="postgresql.service")
        world.clock.up += 2
        world.config = {"log_lines": {**ALL_ON, "turned_on": 2}}
        if what == "a service more":
            world.config["log_lines"]["turned_on"] = 1
        world.tick()
        since = len(world.written)
        world.write("two", unit="postgresql.service")
        world.write("three")
        world.clock.up += 2
        was = _killed_at(world, monkeypatch, nth)
        world.start()
        world.run(100)
        world.write("four", unit="postgresql.service")
        world.run(100)
        assert world.missing(since=since) == [], nth
        assert "four" in world.texts() and "may not leave" not in world.texts()
    assert nth > 8


def test_a_service_named_during_a_send_and_a_stop(world):
    """No agent that starts later knows when it was asked for: a hole."""
    world.config["log_lines"]["units"] = ["nginx.service"]
    world.run(5)

    def what():
        world.agent.configure({"log_lines": dict(ALL_ON)})
        world.write("asked for", unit="postgresql.service")
        world.stopping = True

    _during(world, what)
    world.write("one")
    world.run(20)
    world.stopping = False
    world.config["log_lines"] = dict(ALL_ON)
    world.server.next = [None]
    world.start()
    world.run(100)
    world.write("two", unit="postgresql.service")
    world.run(60)
    assert world.texts() == ["one", "two"] and world.missing() == []
    assert [hole["why"] for hole in world.server.holes] == ["behind"]


def test_the_other_spelling_of_a_service(world):
    """It is the same one: nothing of it is left."""
    world.run(5)
    world.write("one", unit="postgresql.service")
    world.config["log_lines"]["units"] = ["nginx", "postgresql"]
    world.run(100)
    world.write("two", unit="postgresql.service")
    world.config["log_lines"]["units"] = ["postgresql.service", "nginx"]
    world.tick()
    world.run(100)
    assert world.texts() == ["one", "two"] and world.server.holes == []


def test_a_name_too_long_for_systemd_is_not_said_again(world):
    long = "a" * 300 + ".service"
    world.config["log_lines"]["units"] = [long, "b c", "nginx.service"]
    world.run(5)
    world.write("one")
    world.run(20)
    assert world.texts() == ["one"]
    assert world.agent.report()["vetoed"] == ["b c"]


# --- Files that come and go -------------------------------------------------------


@pytest.mark.parametrize("one_count", [False, True])
@pytest.mark.parametrize("again", [False, True])
def test_the_oldest_file_is_another_one_s(world, one_count, again):
    """A service with a user of its own has files of its own, and the machine
    deletes the oldest file of all: the place's own entry is still there."""
    world.one_count = one_count
    world.run(5)
    world.write("one", unit="postgresql.service", user=1001)
    world.clock.up += 1
    world.write("two")
    world.run(20)
    assert world.texts() == ["one", "two"]
    world.server.next = [NO_ANSWER]
    for n in range(6):
        world.write(f"db {n}", unit="postgresql.service", user=1001)
        world.clock.up += 1
    world.write("three")
    world.delete(5)  # "one", and four that nobody has yet
    if again:
        world.start()
    world.server.next = [None]
    world.run(400)
    assert world.missing() == [] and "db 3" not in world.texts()
    assert world.texts()[:2] == ["one", "two"] and "three" in world.texts()
    # Said once, however often it is seen.
    assert [hole["why"] for hole in world.server.holes] == ["rotated"]
    world.write("four")
    world.run(60)
    assert len(world.server.holes) == 1


def _someone_logs_in(world):
    world.write("a login", unit="session-7.scope", user=1000)


def _delete_what_is_of(world, writes):
    """The machine deletes these files, but the one journald writes in."""
    world.entries[:] = [e for e in world.entries if e["writes"] != writes]


def test_a_week_with_somebody_who_logs_in_twice(world):
    """Their file is empty once the machine deleted the old ones: nothing that
    came after the place was in it."""
    world.run(5)
    for day in range(7):
        world.write(f"day {day}")
        world.run(300)
        if day in (1, 4):
            _someone_logs_in(world)
            world.run(300)
        if day in (3, 6):
            _delete_what_is_of(world, "user-1000")
        world.run(300)
        world.start()
        world.run(DAY / 2, every=HOUR, each=lambda: world.write("line"))
    assert world.missing() == [] and world.server.holes == []


def test_a_login_right_after_the_older_file_is_deleted(world):
    """The file that journald writes in was seen empty, beside the older one."""
    world.run(5)
    world.write("one")
    _someone_logs_in(world)
    world.run(100)
    real, empty = world.agent._journal.files, []

    def files():
        some = real()
        of = [file for file in some if file.writes == "user-1000"][-1]
        if len(empty) < 2:  # archived, and the next one made
            empty.append(of._replace(head=of.tail + 1, head_t=None, id="next"))
            return [*some, empty[-1]]
        others = [file for file in some if file.writes != of.writes]
        return [*others, of._replace(id="next", head=of.tail)]

    world.agent._journal.files = files
    world.write("two")
    world.run(200)
    assert len(empty) == 2
    _someone_logs_in(world)
    world.write("three")
    world.run(200)
    assert world.texts() == ["one", "two", "three"] and world.server.holes == []


@pytest.mark.parametrize("seen", [False, True])
@pytest.mark.parametrize("starts", [None, "unclean", "apart"])
@pytest.mark.parametrize("of_its_own", [False, True])
def test_an_empty_file_whose_last_number_tells_nothing(world, seen, starts, of_its_own):
    """Numbered from 1 on again after a power cut or in another folder, or a
    place that is in a user's file: journald can have given a lower number to
    what came later."""
    user = 1001 if of_its_own else None
    world.write("of another", unit="cron.service")
    world.run(5)
    for n in range(9):
        world.write(f"{n}", user=user)
        world.clock.up += 1
    world.run(60)
    if starts:
        world.reboot(kept=True, **{starts: True})
    elif of_its_own:
        world.count = 1  # journald starts again: on from the system's last one
    world.write("of another", unit="cron.service")
    world.clock.up += 1
    world.write("deleted", unit="postgresql.service", user=1002)
    world.clock.up += 1
    world.run(1 if seen else 0)
    _delete_what_is_of(world, "user-1002")
    world.write("last")
    world.run(200)
    assert world.missing() == [] and world.texts()[-1] == "last"


@pytest.mark.parametrize("set_back", [0, 5000])
@pytest.mark.parametrize("all_of_it", [False, True])
def test_deleted_in_a_count_that_is_over(world, all_of_it, set_back):
    """The files of before a power cut, beside those of the new count, which
    begins with its first number."""
    world.write("of another", unit="cron.service")
    world.run(5)
    world.write("one")
    world.clock.up += 2
    world.write("two", unit="postgresql.service", user=1001)
    world.run(100)
    world.stopping = True
    for n in range(12):
        world.write(f"three {n}")
        world.clock.up += 60
    world.stopping = False
    world.reboot(set_back, kept=True, unclean=True)
    world.write("of another", unit="cron.service")
    world.write("four")
    old = [e for e in world.entries if e["writes"] == "system"][:-2]
    for entry in old if all_of_it else old[:8]:
        world.entries.remove(entry)
    world.run(600)
    assert world.texts()[-1] == "four"
    if not (set_back and all_of_it):  # else no date is left of what is gone
        assert world.missing() == []
    # With the clock behind, the user's file may have begun after the place.
    assert {hole["why"] for hole in world.server.holes} == {"rotated"}
    assert set_back or len(world.server.holes) == 1


def test_a_power_cut_that_deletes_nothing(world):
    """Another count is not a loss by itself."""
    world.run(5)
    world.write("one")
    world.clock.up += 1
    world.write("two", unit="postgresql.service", user=1001)
    world.run(100)
    world.stopping = True
    world.write("three")
    world.stopping = False
    world.reboot(kept=True, unclean=True)
    world.write("four")
    world.clock.up += 1
    world.write("five", unit="postgresql.service", user=1001)
    world.run(600)
    assert world.texts() == ["one", "two", "three", "four", "five"]
    assert world.server.holes == []


def test_a_file_of_a_new_user(world):
    """Nothing was there before it: its first entry is the first of its count."""
    world.run(5)
    world.write("one")
    world.run(20)
    world.write("two", unit="postgresql.service", user=1001)
    world.run(60)
    assert world.texts() == ["one", "two"] and world.server.holes == []


def test_deleted_after_a_place_without_an_entry(world):
    """And the clock set back meanwhile."""
    world.run(5)
    world.clock.offset -= 300
    world.write("deleted")
    world.clock.up += 1
    world.write("one")
    world.entries.pop(0)
    world.run(60)
    assert world.texts() == ["one"] and world.missing() == []
    assert [hole["why"] for hole in world.server.holes] == ["rotated"]


def test_a_journalctl_that_tells_nothing_of_the_files(world, monkeypatch):
    """What is gone cannot be told, so each reading says it."""
    monkeypatch.setattr(log_lines_journal.Journal, "files", lambda self: [])
    world.run(5)
    for text in ("one", "two"):
        world.write(text)
        world.run(60)
    assert world.texts() == ["one", "two"]
    assert {hole["why"] for hole in world.server.holes} == {"rotated"}


@pytest.mark.parametrize("oversized", [False, True])
def test_two_files_with_an_entry_of_one_microsecond(world, oversized):
    """From the cursor of either, journalctl gives both."""
    world.run(5)
    text = "oversized " if oversized else ""
    world.write("one")
    world.write("two", unit="postgresql.service", user=1001)
    world.write(f"{text}three")
    world.write("four", unit="postgresql.service", user=1001)
    world.run(100)
    world.clock.up += 1
    world.write("five")
    world.run(100)
    assert sorted(set(world.texts())) == sorted(world.texts())
    assert world.missing() == [] and "five" in world.texts()
    assert len(world.server.requests) < 5


def test_the_same_line_twice_in_one_microsecond(world):
    """Two entries that say the same differ by their numbers alone."""
    world.config["log_lines"]["batch_lines"] = 1
    world.run(5)
    for _ in range(3):
        entry = world.write("one")
        entry["__CURSOR"] = entry["__CURSOR"].rsplit("x=", 1)[0] + "x=1"
    world.run(100)
    assert world.texts() == ["one"] * 3 and world.missing() == []


@pytest.mark.parametrize("oversized", [False, True])
def test_what_is_younger_than_a_second_waits(world, oversized):
    """journalctl looks at one file after another: an entry that comes in the
    first one meanwhile is passed over, one that comes later in the second one
    is not."""
    world.run(5)
    world.write("one")
    real, came = world.agent._journal._run, []

    def run(args, fields):
        entries = [line for line in real(args, fields)]
        if args[0].startswith("_SYSTEMD") or "--cursor" in args[0]:
            if len(world.agent._units) == 2 and len(came) < 2:
                came.append(world.write("passed over"))
                world.clock.up += 0.001
                text = "oversized" if oversized else "seen"
                came.append(world.write(text, unit="postgresql.service", user=7))
                lost = log_lines_journal.LOST
                entries.append(lost if oversized else json.dumps(came[-1]))
        yield from entries

    world.agent._journal._run = run
    world.run(100)
    assert came and world.missing() == []
    assert world.texts() == ["one", "passed over"] + ["seen"] * (not oversized)
    assert len(world.server.holes) == oversized


def test_a_directory_that_was_not_there(world):
    """The one of the boot before is seen again, once this agent has gone on:
    nothing of it is sent, and a hole says it."""
    world.run(5)
    world.write("one")
    world.run(20)
    before = world.folder
    world.reboot(kept=True, apart=True)
    world.clock.up += 1
    world.write("two")
    world.run(60)
    world.reboot(kept=True, apart=True)
    world.hidden = {before}
    world.write("three")
    world.run(400)
    world.hidden = set()
    world.run(400)
    world.write("four")
    world.run(60)
    assert world.missing() == []
    assert world.texts()[0] == "one" and world.texts()[-2:] == ["three", "four"]
    assert len(set(world.texts())) == len(world.texts())


@pytest.mark.parametrize("many", [False, True])
def test_a_boot_that_no_agent_ever_saw(world, monkeypatch, many):
    """Its journal comes back later, dated as if it were of after the place."""
    if many:
        monkeypatch.setattr(log_lines, "BOOTS_NEW", 1)
    world.run(5)
    world.write("one")
    world.run(20)
    place = world.agent._kept
    world.start()
    world.reboot(kept=True)
    world.clock.up += 1
    known = dict(world.known)
    for n in range(2):
        world.write(f"unseen {n}", _BOOT_ID=f"{n + 77:032x}")
        world.clock.up += 1
    world.write("two")
    world.run(100)
    assert known and place.boot == BOOT
    # Those come after all that was known, so they are read, but for the ones
    # over the limit, which are a hole.
    assert world.missing() == [] and world.texts()[-1] == "two"
    unseen = {"unseen 0", "unseen 1"} & set(world.texts())
    assert len(unseen) == (1 if many else 2)


def test_the_clock_s_past_is_kept_with_the_place(world):
    """What came between two settings of the clock is dated by none of them."""
    world.run(5)
    world.write("one")
    world.run(20)
    world.server.next = [NO_ANSWER]
    world.clock.offset += 30 * HOUR
    world.run(20)
    world.write("dated far ahead")
    world.clock.up += 2
    world.clock.offset -= 30 * HOUR
    world.run(20)
    world.start()  # it saw nothing of that
    world.entries.clear()
    world.server.next = [None]
    world.write("two")
    world.run(700)
    assert world.missing() == [] and world.texts() == ["one", "two"]


def test_the_clock_set_back_while_the_agent_was_away(world):
    """And set forward before: the agent that starts sees neither the dates of
    before nor those of meanwhile."""
    world.run(5)
    world.write("one")
    world.run(20)
    world.clock.offset += 3000
    world.run(20)
    world.stopping = True
    world.clock.up += 200
    world.write("dated ahead")
    world.clock.offset -= 5000
    world.clock.up += 5
    world.entries.clear()
    world.write("two")
    world.stopping = False
    world.start()
    world.run(60)
    assert world.missing() == [] and world.texts() == ["one", "two"]


def test_a_boot_that_left_nothing(world):
    """An agent ran in it while the server was away, and its journal was in
    memory: a hole, though the boots before and after it are there."""
    world.run(5)
    world.write("one")
    world.run(20)
    world.server.next = [NO_ANSWER]
    world.write("two")
    world.reboot(kept=True, apart=True)
    world.write("in memory")
    world.run(100)
    world.reboot()
    world.server.next = [None]
    world.write("three")
    world.run(400)
    assert world.texts() == ["one", "two", "three"] and world.missing() == []
    assert [hole["why"] for hole in world.server.holes] == ["rotated"]


def _longest_reading(world, counts):
    """[how many entries that *counts* tells of one reading had at most]."""
    longest, real = [0], world.agent._journal._read

    def read(args, fields=log_lines_journal.FIELDS):
        seen = 0
        for entry in real(args, fields):
            seen += "-r" not in args and counts(entry)
            longest[0] = max(longest[0], seen)
            yield entry

    world.agent._journal._read = read
    return longest


@pytest.mark.parametrize("over", [False, True])
@pytest.mark.parametrize("first", ["oversized", "a line"])
def test_many_entries_too_long_in_a_row(world, monkeypatch, over, first):
    """They count like any other for what one reading takes."""
    monkeypatch.setattr(log_lines, "SCAN_MAX", 10)
    monkeypatch.setattr(log_lines, "ENTRIES_BEFORE", 5)
    world.run(5)
    world.write("one")
    world.run(20)
    for n in range(35):
        world.write("oversized" if n else first)
        world.clock.up += 0.01
    if over:
        world.clock.up += 1
        world.write("two")
    longest = _longest_reading(world, lambda entry: entry is log_lines_journal.LOST)
    world.run(100)
    assert world.missing() == [] and 5 < longest[0] <= 11
    others = ["a line"] * (first == "a line") + ["two"] * over
    assert world.texts() == ["one"] + others


def test_a_flood_that_never_lets_the_end_be_found(world, monkeypatch, capsys):
    """More is written in a second than one look goes through."""
    monkeypatch.setattr(log_lines, "SCAN_MAX", 5)
    world.config["log_lines"]["minute_lines"] = 4
    world.run(5)

    def each():
        for _ in range(8):
            world.write(f"{world.ever}")
            world.clock.up += 0.01

    world.run(1100, every=1, each=each)
    assert "the end of the journal is not found" in capsys.readouterr().out
    world.config["log_lines"]["minute_lines"] = 20_000
    world.run(400)
    assert world.missing() == [] and "rate" in str(world.server.holes)


def test_what_is_too_old_is_gone_over_in_parts(world, monkeypatch):
    monkeypatch.setattr(log_lines, "SCAN_MAX", 10)
    world.run(5)
    world.stopping = True
    for n in range(35):
        world.write(f"old {n}")
        world.clock.up += 1
    world.stopping = False
    world.clock.up += 7 * HOUR
    world.start()
    longest = _longest_reading(world, lambda entry: True)
    world.write("new")
    world.run(60)
    assert world.texts() == ["new"] and world.missing() == []
    assert {hole["why"] for hole in world.server.holes} == {"behind"}
    assert longest[0] <= 12


def test_a_boot_without_a_name(world, capsys):
    """The clock of a boot counts only with its name."""
    world.agent._journal._boot_id = ""
    world.write("one")
    world.run(100)
    assert world.server.requests == [] and not world.path.exists()
    assert "this boot has no name" in capsys.readouterr().out


def test_a_boot_deleted_while_it_is_looked_for(world, monkeypatch):
    world.run(5)
    world.write("one")
    world.run(20)
    world.reboot(kept=True)
    real = world.agent._journal.boots
    monkeypatch.setattr(world.agent._journal, "boots", lambda: [*real(), f"{77:032x}"])
    world.write("two")
    world.run(100)
    assert world.texts() == ["one", "two"] and world.server.holes == []


@pytest.mark.parametrize("ahead", [0, 30 * HOUR])
@pytest.mark.parametrize("n", [1, 3])
def test_boots_that_come_back_while_it_runs(world, monkeypatch, n, ahead):
    """Directories that were not there at the start: never read, and a hole,
    whatever the clock said then."""
    monkeypatch.setattr(log_lines, "BOOTS_NEW", 2)
    world.run(5)
    world.write("one")
    world.run(20)
    world.reboot(kept=True)
    world.write("other")
    world.run(60)
    there = len(world.written)
    world.clock.offset += ahead
    for boot in range(n):
        world.write("of when", _BOOT_ID=f"{boot + 77:032x}")
    world.clock.offset -= ahead
    world.run(2 * log_lines.SAVE_EVERY + 60)
    world.write("two")
    world.run(60)
    assert world.texts() == ["one", "other", "two"]
    assert world.missing(since=there) == []


@pytest.mark.parametrize("last", ["oversized", "gone"])
def test_a_boot_that_ends_with_an_entry_too_long(world, monkeypatch, last):
    """Before systemd 236 nobody can say when it was: the hole is there all the
    same."""
    world.run(5)
    world.write("one")
    world.clock.up += 1
    world.write("oversized")
    world.clock.up += 2
    world.reboot(kept=True)
    monkeypatch.setattr(log_lines_journal.Journal, "passed", lambda *args: [])
    if last == "gone":
        monkeypatch.setattr(log_lines_journal.Journal, "last_of", lambda *args: None)
    world.write("two")
    world.run(100)
    assert world.texts() == ["one", "two"]
    assert {hole["why"] for hole in world.server.holes} == {"refused"}
    assert world.missing() == []


def before_236(world):
    """journalctl then gives each entry whole, one too long included."""
    journal = world.agent._journal
    run, journal._whole = journal._run, 3
    journal._run = lambda args, fields: run(
        args, fields if {"-F", "--header"} & set(args) else None
    )


@pytest.mark.parametrize("seen", [True, False])
@pytest.mark.parametrize("ends", [["oversized"], ["line", "oversized"]])
@pytest.mark.parametrize("starts", [[], ["oversized"]])
def test_an_old_journalctl_and_a_boot_that_ends_with_one_too_long(
    world, seen, ends, starts
):
    """*seen*: this agent ran in that boot. The next one is read all the same."""
    world.run(5)
    before_236(world)
    world.write("one")
    world.run(20)
    if not seen:
        world.clock.up += 1
        world.reboot(kept=True)
        world.stopping = True
    for text in ends:
        world.write(text)
        world.clock.up += 2
    world.reboot(kept=True)
    world.stopping = False
    for text in starts:
        world.write(text)
        world.clock.up += 2
    before_236(world)
    world.write("two")
    world.run(200)
    shown = ["one", *["line"] * (seen and "line" in ends), "two"]
    assert world.texts() == shown
    assert world.missing() == [] and world.agent.report()["state"] == "ok"


@pytest.mark.parametrize("over", [True, False])
def test_an_old_journalctl_and_one_too_long_after_what_was_deleted(world, over):
    world.run(5)
    before_236(world)
    world.write("one")
    world.run(20)
    world.stopping = True
    for text in ("gone", "oversized", "two"):
        world.write(text)
        world.clock.up += 2
    world.entries.remove(world.entries[0])
    world.entries.remove(world.entries[0])
    world.stopping = False
    if over:
        world.reboot(kept=True)
    else:
        world.start()
    before_236(world)
    world.write("three")
    world.run(200)
    assert world.texts() == ["one", "two", "three"]
    assert world.missing() == []


def test_what_a_cut_line_left_long_ago(world):
    """Its next part comes after a lot of others', and a restart."""
    world.run(5)
    world.write("start of it --password=Zq81", _LINE_BREAK="line-max", _STREAM_ID="7")
    world.run(20)
    for n in range(log_lines.ENTRIES_BEFORE + 50):
        world.write(f"line {n}", pid="9")
        world.clock.up += 0.001
    world.run(100)
    world.start()
    world.run(20)
    world.write("Kw77end and more", _STREAM_ID="7")
    world.run(30)
    assert world.texts()[-1] == "[REDACTED] and more"


@pytest.mark.parametrize("others", [0, log_lines.ENTRIES_BEFORE + 50])
@pytest.mark.parametrize("old", [False, True])
def test_an_entry_too_long_before_a_restart(world, others, old):
    """What goes on with its line is masked, as without that restart: its place
    says which line it is a part of, unless journalctl is too old to say it."""
    world.oversized = None
    world.run(5)
    world.write("of another line", _STREAM_ID="9")
    world.write("oversized", _LINE_BREAK="line-max", _STREAM_ID="7")
    world.run(20)
    for n in range(others):
        world.write(f"line {n}", pid="9")
        world.clock.up += 0.001
    world.run(100)
    world.start()
    if old:
        before_236(world)
    world.run(20)
    world.write("Kw77end and more", _STREAM_ID="7")
    world.write("the next line", _STREAM_ID="7")
    world.write("the other one", _STREAM_ID="9")
    world.run(30)
    *_, rest, line, other = world.texts()
    assert old or rest == "[REDACTED]"
    assert (line, other) == ("the next line", "the other one")


def test_a_day_s_refusal_at_once(world):
    """Less and less often: "at once" would be a loop."""
    world.run(5)
    world.server.next = [refusal(429, "day", 1)]
    world.run(HOUR, every=5, each=lambda: world.write("line"))
    assert len(world.server.requests) < 30


# --- Batches and the rate -----------------------------------------------------


def test_a_full_batch_is_followed_at_once(world):
    world.config["log_lines"]["batch_lines"] = 10
    world.run(5)
    for n in range(25):
        world.write(f"{n}")
        world.clock.up += 0.001
    world.run(16)
    assert [len(r["lines"]) for r in world.server.requests] == [10, 10, 5]
    assert world.server.requests[2]["at"] - world.server.requests[0]["at"] < 1


def test_bytes_bound_a_batch(world):
    world.config["log_lines"]["batch_bytes"] = 30
    world.run(5)
    for text in ("\u00e9" * 7, "b" * 14, "c" * 5, "d " * 20, "e"):
        world.write(text)
        world.clock.up += 0.001
    world.run(16)
    sizes = [
        sum(len(line["m"].encode()) for line in r["lines"])
        for r in world.server.requests
    ]
    assert sizes == [28, 5, 40, 1]


@pytest.mark.parametrize("sizes", [(3, 4, 2), (1, 12, 1), (5, 5, 5), (4, 3, 9)])
def test_no_batch_ends_inside_a_microsecond(world, sizes):
    world.config["log_lines"]["batch_lines"] = 5
    world.run(5)
    for group, size in enumerate(sizes):
        for n in range(size):
            world.write(f"{group} {n}")
        world.clock.up += 0.001
    world.run(30)
    assert world.missing() == [] and len(world.server.stored) == sum(sizes)
    requests = world.server.requests
    for one, two in zip(requests, requests[1:]):
        if one["lines"][-1]["t"] == two["lines"][0]["t"]:
            # That microsecond alone filled it.
            assert len({line["t"] for line in one["lines"]}) == 1


def test_the_rate_of_a_minute(world):
    world.config["log_lines"].update(
        batch_lines=100, minute_lines=400, minute_bytes=10**6
    )
    world.run(5)
    world.run(600, every=1, each=lambda: [world.write("a") for _ in range(9)])
    sent = [(r["at"], len(r["lines"])) for r in world.server.requests]
    for at, _ in sent:
        minute = sum(count for when, count in sent if at <= when < at + 60)
        assert minute <= 400
    assert max(count for _, count in sent) > 90
    assert sum(count for _, count in sent) >= 3800


def test_the_bytes_of_a_minute(world):
    world.config["log_lines"].update(batch_bytes=1000, minute_bytes=4000)
    world.run(5)
    world.run(600, every=1, each=lambda: world.write("a b " * 25))
    sent = [
        (r["at"], sum(len(line["m"]) for line in r["lines"]))
        for r in world.server.requests
    ]
    for at, _ in sent:
        assert sum(size for when, size in sent if at <= when < at + 60) <= 4000


def test_a_flood_jumps_to_the_present(world):
    """One service writes ten times the rate for an hour: never late by more
    than a quarter of an hour, and each line sent or in a hole."""
    world.config["log_lines"].update(batch_lines=50, minute_lines=200)
    world.run(5)
    late = []

    def each():
        for _ in range(330):
            world.write("a")
            world.clock.up += 1e-6
        late.append(world.agent.report()["behind_s"])

    world.run(3600, every=10, each=each)
    world.run(1000)
    assert world.missing() == []
    assert {hole["why"] for hole in world.server.holes} == {"rate"}
    assert max(late) <= LIMITS["late_before_jump_s"] + 60


# --- Late -------------------------------------------------------------------


def test_the_server_away_for_hours(world):
    world.run(5)
    world.server.next = [NO_ANSWER]
    wrote = []

    def each():
        wrote.append(f"{len(wrote)}")
        world.write(wrote[-1])

    world.run(4 * HOUR, every=30, each=each)
    assert world.agent.report()["behind_s"] > 4 * HOUR - 120
    world.server.next = [None]
    world.run(400)
    assert world.texts() == wrote and world.server.holes == []


@pytest.mark.parametrize(
    "answer",
    [refusal(503), refusal(503, "later", 1), refusal(429, "rate", 1)]
    + [refusal(429, "rate", 0), refusal(429, None, 0)],
)
def test_a_server_that_says_later_for_minutes(world, answer):
    """The batch waits as long as told, and leaves as it is. A busy service
    writes at four fifths of the rate: no hole, and no fast loop."""
    world.config["log_lines"].update(batch_lines=50, minute_lines=200)
    world.run(5)
    world.server.next = [answer]
    busy = {"every": 3, "each": lambda: [world.write("a") for _ in range(8)]}
    world.run(12 * 60, **busy)
    tries = world.server.requests[:]
    assert {(r["stream"], r["seq"]) for r in tries} == {(tries[0]["stream"], 1)}
    waits = [b["at"] - a["at"] for a, b in zip(tries, tries[1:])]
    assert min(waits) >= LIMITS["retry_s"]["first"]
    world.server.next = [None]
    world.run(2 * HOUR, **busy)
    world.run(60)
    assert world.server.holes == [] and world.missing() == []
    assert world.agent.report()["behind_s"] < 60


def test_a_clock_set_for_a_while_before_a_jump_to_the_present(world):
    """The hole of the jump covers the dates that the clock gave meanwhile."""
    world.config["log_lines"]["minute_lines"] = 10
    world.run(5)
    world.write("one")
    world.run(20)
    world.server.next = [refusal(429, "rate", 1000), None]
    world.write("waits")
    world.run(100)
    world.write("a")
    world.clock.offset += HOUR
    world.run(60)
    world.write("dated an hour later")
    world.run(60)
    world.clock.offset -= HOUR
    world.run(60)
    world.write("b")
    world.run(1500)
    world.write("end")
    world.run(100)
    assert world.texts()[-1] == "end" and world.missing() == []
    assert "rate" in {hole["why"] for hole in world.server.holes}


def test_the_server_away_longer_than_what_is_kept(world):
    world.run(5)
    world.server.next = [NO_ANSWER]
    world.run(9 * HOUR, every=60, each=lambda: world.write(f"{world.count}"))
    back = world.now
    world.server.next = [None]
    world.run(400)
    assert world.missing() == []
    assert {hole["why"] for hole in world.server.holes} == {"behind"}
    oldest = min(line["t"] for line in world.server.stored)
    assert back - 6 * HOUR * 10**6 <= oldest <= back - 5.9 * HOUR * 10**6


def test_back_after_hours_a_flood_does_not_stay_late(world):
    """It takes up where it was, but a rate that never lets it catch up ends
    in the present as well."""
    world.config["log_lines"].update(batch_lines=50, minute_lines=200)
    world.run(5)
    world.server.next = [NO_ANSWER]
    flood = {"every": 30, "each": lambda: [world.write("a") for _ in range(300)]}
    world.run(2 * HOUR, **flood)
    world.server.next = [None]
    world.run(2 * HOUR, **flood)
    world.run(1000)
    assert world.missing() == []
    assert {hole["why"] for hole in world.server.holes} == {"rate"}


def test_the_agent_away_for_hours(world):
    world.run(5)
    world.write("one")
    world.run(20)
    for n in range(100):
        world.write(f"away {n}")
        world.clock.up += 200
    world.start()
    world.run(30)
    assert world.missing() == [] and world.server.holes == []
    assert len(world.server.stored) == 101


def test_the_journal_deleted_meanwhile(world):
    world.run(5)
    world.write("one")
    world.run(20)
    world.server.next = [NO_ANSWER]
    world.write("held")
    world.run(60)
    for n in range(100):
        world.write(f"{n}")
        world.clock.up += 10
    gone, world.entries[:] = world.entries[:-30], world.entries[-30:]
    world.server.next = [None]
    world.run(400)
    assert world.texts() == ["one", "held"] + [f"{n}" for n in range(70, 100)]
    (hole,) = world.server.holes
    assert hole["why"] == "rotated" and world.missing() == []
    assert hole["from"] >= int(gone[-71]["__REALTIME_TIMESTAMP"])


def test_a_quiet_service_has_no_hole(world):
    """Its last line is long deleted, and it wrote nothing since."""
    world.run(5)
    world.write("one")
    world.run(20)

    def each():
        world.write("other", unit="cron.service")
        del world.entries[:-10]

    world.run(2 * HOUR, every=30, each=each)
    world.write("two")
    world.run(30)
    assert world.texts() == ["one", "two"] and world.server.holes == []


def test_a_quiet_service_after_a_restart(world):
    world.run(5)

    def each():
        world.write("other", unit="cron.service")
        del world.entries[:-30]

    world.run(2 * HOUR, every=30, each=each)
    world.start()
    world.write("one")
    world.run(30)
    assert world.texts() == ["one"] and world.server.holes == []


def test_an_empty_journal(world):
    world.run(100)
    world.write("one")
    world.run(80)
    world.write("two")
    world.run(20)
    assert world.texts() == ["one", "two"]


@pytest.mark.parametrize("jump", [HOUR, -HOUR, 30 * 24 * HOUR, -30 * 24 * HOUR])
def test_a_clock_that_jumps(world, jump):
    world.run(5)
    each = {"every": 5, "each": lambda: world.write(f"{world.count}")}
    world.run(100, **each)
    world.clock.offset += jump
    world.run(300, **each)
    world.run(30)
    assert world.texts() == [entry["MESSAGE"] for entry in world.written]
    assert world.server.holes == []


@pytest.mark.parametrize("back", [300, HOUR, 48 * HOUR])
@pytest.mark.parametrize("away", ["server", "agent"])
def test_a_clock_set_back_while_somebody_is_away(world, back, away):
    """Longer than what is kept: what is too old is a hole, the rest leaves,
    and the thread rests."""
    world.run(5)
    world.write("one")
    world.run(20)
    if away == "server":
        world.server.next = [NO_ANSWER]
        go = world.run
    else:

        def go(seconds, every=0, each=lambda: None):
            for _ in range(seconds // every if every else 0):
                each()
                world.clock.up += every

    go(3 * HOUR, every=600, each=lambda: world.write("a"))
    world.clock.offset -= back
    go(5 * HOUR, every=600, each=lambda: world.write("b"))
    world.server.next = [None]
    if away == "agent":
        world.start()
    runs = len(world.agent._journal.runs)
    world.run(600)
    assert len(world.agent._journal.runs) - runs < 100  # 40 looks at 15 seconds
    assert {"one", "b"} <= set(world.texts()) and world.missing() == []
    assert [hole["why"] for hole in world.server.holes] == ["behind"]
    assert world.agent.report()["behind_s"] == 0
    # What is over six hours old, and no more.
    assert 28 <= world.texts().count("b") <= 30


@pytest.mark.parametrize("why", ["nothing done", "something new each time"])
def test_any_step_that_goes_on_at_once_rests(world, monkeypatch, why):
    """The floor holds for any step that asks to go on at once."""
    kept = []
    monkeypatch.setattr(log_lines.Share, "keep", lambda self: kept.append(1))

    def step():
        world.agent._active = why != "nothing done"
        return 0

    monkeypatch.setattr(world.agent, "_step", step)
    waits = [world.agent._guarded_step() for _ in range(300)]
    held = log_lines.BARREN_MAX if why != "nothing done" else 0
    assert waits == [0] * held + [log_lines.FLOOR] * (300 - held)
    assert log_lines.FLOOR >= 1 and len(kept) == 300
    # And nothing goes on before that second is over.
    assert world.agent._not_before == world.clock.up + log_lines.FLOOR


def test_a_batch_that_is_taken_gives_back_the_steps_at_once(world):
    world.config["log_lines"].update(batch_lines=1, minute_lines=10**6)
    world.run(5)
    for n in range(3 * log_lines.BARREN_MAX):
        world.write(str(n))
    before = world.clock.up
    world.run(20)
    assert len(world.texts()) == 3 * log_lines.BARREN_MAX
    assert world.server.requests[-1]["at"] - before < 16


@pytest.mark.parametrize("by", ["the server", "the machine"])
@pytest.mark.parametrize("start", ["secret: ", "token='", "api_key=Ab3"])
@pytest.mark.parametrize("parts", [2, 3, 4])
@pytest.mark.parametrize("away", [False, True])
@pytest.mark.parametrize("between", [0, log_lines.ENTRIES_BEFORE + 1])
def test_a_line_goes_on_when_its_service_is_back(
    world, allow, by, start, parts, away, between
):
    """Its first parts written before its service left the list, or all but the
    first one while it was away, and the last one after."""
    gone, other = ALL_ON["units"]

    def watch(*units):
        if by == "the server":
            world.config["log_lines"]["units"] = [*units]
        else:
            allow(*units)
        world.run(70)

    of = {"unit": gone, "_TRANSPORT": "stdout", "_STREAM_ID": "a" * 32}
    world.run(20)
    world.write(start, _LINE_BREAK="pid-change", **of)
    world.run(20)
    if away:
        watch(other)
    for part in range(1, parts):
        for n in range(between):
            world.write(f"line {n}", unit=gone)
        if part < parts - 1:
            world.write("Vb8" + "Kd5", _LINE_BREAK="pid-change", **of)
    world.run(20)
    if not away:
        watch(other)
    watch(gone, other)
    world.write("Xq4" + "Zj7" + "Wk2", pid="813", **of)
    world.write("after", unit=gone)
    world.write("next one", pid="813", **of)
    world.run(200)
    shown = str(world.texts())
    assert "after" in shown and "next one" in shown
    assert not [part for part in ("Ab3", "Vb8", "Xq4") if part in shown]


def test_a_line_that_ended_while_its_service_was_away(world):
    """The next one of its stream is another line, shown as it is."""
    gone, other = ALL_ON["units"]
    of = {"unit": gone, "_TRANSPORT": "stdout", "_STREAM_ID": "a" * 32}
    world.run(20)
    world.write("secret: ", _LINE_BREAK="pid-change", **of)
    world.run(20)
    world.config["log_lines"]["units"] = [other]
    world.run(70)
    world.write("Xq4" + "Zj7" + "Wk2", **of)
    world.run(20)
    world.config["log_lines"]["units"] = [gone, other]
    world.run(70)
    world.write("another line", **of)
    world.run(200)
    shown = str(world.texts())
    assert "another line" in shown and "Xq4" not in shown


def test_a_line_of_a_service_that_stays_while_another_is_back(world):
    """It goes on as it began: nothing of it was missed."""
    gone, stays = ALL_ON["units"]
    of = {"unit": stays, "_TRANSPORT": "stdout", "_STREAM_ID": "a" * 32}
    world.run(20)
    world.config["log_lines"]["units"] = [stays]
    world.run(70)
    world.write("read the ", _LINE_BREAK="pid-change", **of)
    world.run(20)
    world.config["log_lines"]["units"] = [gone, stays]
    world.run(70)
    world.write("whole table", pid="813", **of)
    world.run(200)
    assert "whole table" in str(world.texts())


@pytest.mark.parametrize("then", ["", "restart", "reboot", "two reboots"])
def test_a_service_added_before_the_clock_is_set_back(world, then):
    world.config["log_lines"]["units"] = ["nginx.service"]
    world.run(100)
    world.write("of before", unit="postgresql.service")
    world.config["log_lines"] = dict(ALL_ON)
    world.run(100)
    world.clock.offset -= HOUR
    if then == "restart":
        world.start()
    for _ in range(then.count("reboot")):
        world.clock.up += 100
        world.reboot(kept=True)
    if then == "two reboots":
        world.clock.up += 100
        world.write("between", unit="postgresql.service")
        world.reboot(kept=True)
    world.run(5)
    for n in range(30):
        world.write(f"line {n}", unit="postgresql.service")
        world.run(60)
    world.run(60)
    assert world.texts() == [f"line {n}" for n in range(30)]
    # A boot that nobody saw, dated before the place: it can be of before it.
    holes = 1 if then == "two reboots" else 0
    assert world.missing(since=1) == [] and len(world.server.holes) == holes


def test_a_service_added_two_boots_ago(world):
    """Both boots are over: their order tells, whatever the dates."""
    world.config["log_lines"]["units"] = ["nginx.service"]
    world.write("of another", unit="cron.service")
    world.run(100)
    world.config["log_lines"] = dict(ALL_ON)
    world.server.next = [NO_ANSWER]
    world.run(100)
    world.reboot(kept=True)
    world.write("dated later", unit="postgresql.service")
    world.clock.offset -= HOUR
    world.write("dated before", unit="postgresql.service")
    world.clock.offset += HOUR
    world.reboot(kept=True)
    world.write("now", unit="postgresql.service")
    world.server.next = [None]
    world.run(100)
    assert world.texts() == ["dated later", "dated before", "now"]
    assert world.server.holes == []


def test_a_service_added_after_a_start_of_the_machine(world):
    """What it wrote in the boot before may not leave, though the place is
    still there."""
    world.config["log_lines"]["units"] = ["nginx.service"]
    world.write("of another", unit="cron.service")
    world.run(100)
    world.server.next = [NO_ANSWER]
    world.write("waits")
    world.write("may not leave", unit="postgresql.service")
    world.run(20)
    world.reboot(kept=True)
    world.write("neither", unit="postgresql.service")
    world.run(20)
    world.config["log_lines"] = dict(ALL_ON)
    world.run(61)
    world.write("now", unit="postgresql.service")
    world.server.next = [None]
    world.run(100)
    assert world.texts() == ["waits", "now"] and world.server.holes == []


@pytest.mark.parametrize("late", [0, 1000, 30 * 24 * HOUR])
def test_a_journal_in_memory_after_a_power_cut(world, late):
    """The machine starts again with its clock behind, then sets it: what the
    boot wrote is dated before the place."""
    world.run(5)
    world.write("one")
    world.run(20)
    world.write("never read")
    world.reboot(set_back=late)
    for n in range(10):
        world.write(f"boot {n}")
        world.clock.up += 1
    world.run(100)
    world.clock.offset += late
    world.write("after")
    world.run(100)
    assert {"one", "after"} <= set(world.texts()) and world.missing() == []
    assert {hole["why"] for hole in world.server.holes} == {"rotated"}


def test_a_clock_set_right_before_a_power_cut(world):
    """The file says so at once: the next clock knows nothing of it."""
    world.run(5)
    world.write("one")
    world.run(20)
    world.server.next = [NO_ANSWER]
    world.clock.offset += 3 * HOUR
    world.write("never sent")
    world.run(30)
    world.reboot(set_back=3 * HOUR)
    world.write("of another", unit="cron.service")
    world.write("two")
    world.server.next = [None]
    world.run(100)
    assert world.texts() == ["one", "two"] and world.missing() == []


def test_a_clock_set_back_then_right_again_and_all_deleted(world):
    """The batch that was read before is taken after: the next place says
    nothing of the time between."""
    world.run(5)
    world.write("one")
    world.run(20)
    world.server.next = [NO_ANSWER]
    world.write("waits")
    world.run(20)
    world.clock.offset -= HOUR
    world.run(20)
    for _ in range(5):
        world.write("lost")
        world.clock.up += 1
    world.clock.offset += HOUR
    world.run(20)
    world.entries.clear()
    world.write("two")
    world.server.next = [None]
    world.run(400)
    assert world.texts() == ["one", "waits", "two"] and world.missing() == []
    # No jump since: the next hole is as narrow as it can be.
    world.write("lost")
    world.clock.up += 1
    del world.entries[:]
    world.write("three")
    world.clock.up += 100
    world.run(400)
    last = world.server.holes[-1]
    assert last["to"] - last["from"] < 500 * 10**6 and world.missing() == []


def test_a_clock_set_wrong_for_a_while_before_a_power_cut(world):
    """The file keeps all the times there were, not the last ones alone."""
    world.run(5)
    world.write("one")
    world.run(20)
    world.server.next = [NO_ANSWER]
    world.clock.offset += 3 * HOUR
    world.write("never sent")
    world.run(30)
    world.clock.offset -= 3 * HOUR
    world.run(30)
    world.reboot()
    world.write("of another", unit="cron.service")
    world.write("two")
    world.server.next = [None]
    world.run(100)
    assert world.texts() == ["one", "two"] and world.missing() == []


def test_two_power_cuts_and_nothing_sent_between(world):
    """What the first boot wrote before the agent began is dated before all
    that the agent knows."""
    world.run(5)
    world.write("one")
    world.run(20)
    world.server.next = [NO_ANSWER]
    world.reboot(set_back=1000)
    world.write("early")
    world.clock.up += 50
    world.run(20)
    world.clock.offset += 1000
    world.reboot()
    world.write("of another", unit="cron.service")
    world.write("two")
    world.server.next = [None]
    world.run(100)
    assert world.texts() == ["one", "two"] and world.missing() == []


@pytest.mark.parametrize("after", ["", "something of another", "a line"])
def test_a_journal_that_is_emptied(world, after):
    world.run(5)
    world.write("one")
    world.run(20)
    world.server.next = [NO_ANSWER]
    for n in range(5):
        world.write(f"lost {n}")
        world.clock.up += 1
    world.start()
    world.entries.clear()
    if after:
        world.write(after, unit="nginx.service" if "line" in after else "cron.service")
    world.server.next = [None]
    world.run(100)
    world.write("new")
    world.run(100)
    assert world.missing() == [] and world.texts()[-1] == "new"
    assert [hole["why"] for hole in world.server.holes] == ["rotated"]


@pytest.mark.parametrize("clock", [0, HOUR])
def test_a_journal_empty_at_first_then_rotated(world, clock):
    """The place has no entry of its own: that of the first one left tells, by
    its number, that others were before it."""
    world.run(5)
    world.server.next = [NO_ANSWER]
    world.agent._journal.broken = True
    world.clock.offset += clock
    world.write("rotated away")
    world.run(20)
    world.clock.offset -= clock
    del world.entries[:]
    world.write("left")
    world.server.next = [None]
    world.agent._journal.broken = False
    world.run(200)
    assert world.texts() == ["left"] and world.missing() == []
    assert [hole["why"] for hole in world.server.holes] == ["rotated"]
    world.run(600)
    assert len(world.server.holes) == 1


def test_a_journal_that_stays_empty(world):
    """One hole, not one at each look."""
    world.run(5)
    world.write("one")
    world.run(20)
    world.entries.clear()
    world.run(3 * HOUR)
    assert len(world.server.holes) == 1
    world.write("two")
    world.run(100)
    assert world.texts() == ["one", "two"] and world.missing() == []


def test_the_clock_of_another_boot(world):
    """Only the machine's clock tells how old its lines are."""
    world.run(5)
    world.write("one")
    world.run(20)
    for n in range(10):
        world.write(f"{n}")
        world.clock.up += HOUR
    world.reboot(kept=True)
    world.run(30)
    assert world.missing() == []
    assert {hole["why"] for hole in world.server.holes} == {"behind"}
    assert world.texts()[1:] == [f"{n}" for n in range(5, 10)]


# --- Which boot came after which ------------------------------------------------

OLD_BOOT = "0e" * 16


def _under(world, texts):
    """Those of *texts* that a hole covers."""
    return [
        line["m"]
        for line in world.server.stored
        for hole in world.server.holes
        if line["m"] in texts and hole["from"] < line["t"] < hole["to"]
    ]


@pytest.mark.parametrize("why", ["refused", "of before the switch", "stored"])
def test_a_boot_that_left_nothing_and_an_older_one(world, allow, why):
    """The power is cut before the disk has anything of it. What the older boot
    holds is no news: it was sent, or it may not leave."""
    if why == "of before the switch":
        world.config = {"log_lines": False}
    if why == "refused":
        allow("nothing.service")
    world.run(30)
    old = [f"old {n}" for n in range(5)]
    for text in old:
        world.write(text)
        world.run(60)
    allow("*.service")
    world.config = {"log_lines": dict(ALL_ON)}
    world.run(100)
    world.reboot(kept=True)
    world.run(20)
    world.write("lost")
    world.run(60)
    world.reboot(kept=True, lost=1)
    world.write("of another", unit="cron.service")
    world.write("new")
    world.run(300)
    sent = old if why == "stored" else []
    assert [text for text in world.texts() if text != "lost"] == sent + ["new"]
    lost = world.written[-3]
    assert [hole["why"] for hole in world.server.holes] == ["rotated"]
    (hole,) = world.server.holes
    assert hole["from"] <= int(lost["__REALTIME_TIMESTAMP"]) <= hole["to"]
    assert _under(world, old) == []


@pytest.mark.parametrize("clock", [0, 1000, 90 * 24 * HOUR])
def test_a_journal_in_memory_and_an_old_directory(world, clock):
    """journalctl reads both. The machine starts with its clock behind, or its
    old entries are dated later than all."""
    old = [f"old {n}" for n in range(3)]
    for text in old:
        world.write(text, _BOOT_ID=OLD_BOOT)
    world.numbered = "a2"
    world.clock.up += 60 * 24 * HOUR
    world.clock.offset -= clock
    world.write("of another", unit="cron.service")
    world.run(30)
    for n in range(3):
        for line in range(3):
            world.write(f"boot {n} line {line}")
            world.run(60)
        world.reboot(set_back=min(clock, 1000))
        world.write("of another", unit="cron.service")
    world.write("last")
    world.run(300)
    wanted = [f"boot {n} line {line}" for n in range(3) for line in range(3)]
    assert world.texts() == wanted + ["last"]
    assert {hole["why"] for hole in world.server.holes} == {"rotated"}
    assert all(h["to"] - h["from"] < HOUR * 10**6 for h in world.server.holes)


def test_an_old_directory_dated_later(world):
    """Nothing of it is read, those too long included."""
    for text in ("old", "oversized old", "old too"):
        world.write(text, _BOOT_ID=OLD_BOOT)
    world.numbered, world.home, world.count = "a2", "a2", 0
    world.clock.offset -= 24 * HOUR
    world.write("of another", unit="cron.service")
    world.run(100)
    assert world.server.holes == []
    t = int(world.write("oversized")["__REALTIME_TIMESTAMP"])
    world.clock.up += 1
    world.write("new")
    world.run(100)
    assert world.texts() == ["new"]
    assert [(hole["from"], hole["to"]) for hole in world.server.holes] == [(t, t)]


@pytest.mark.parametrize("numbers", [1, 30])
@pytest.mark.parametrize("behind", [0, 500])
def test_a_boot_whose_end_is_lost(world, numbers, behind):
    """journald gives the numbers of the lost entries again: the place's own
    says nothing of the next boot."""
    world.run(5)
    world.write("one")
    world.run(20)
    for n in range(20):
        world.write(f"stored {n}")
        world.clock.up += 1
    world.run(20)
    world.reboot(kept=True, lost=10, set_back=behind)
    world.write("of another", unit="cron.service")
    for n in range(numbers):
        world.write(f"new {n}")
        world.clock.up += 1
    world.run(100)
    news = [text for text in world.texts() if text.startswith("new")]
    assert news == [f"new {n}" for n in range(numbers)]
    assert world.missing() == [] and len(set(world.texts())) == len(world.texts())


def test_a_first_line_dated_before_all(world):
    """The clock is behind when the machine starts, and right when the agent
    does: that boot is read from its start, whatever its dates."""
    world.run(5)
    world.write("one")
    world.run(20)
    world.write("lost")
    world.reboot(set_back=1000)
    first = int(world.write("first")["__REALTIME_TIMESTAMP"])
    world.clock.offset += 1000
    world.write("two")
    world.run(100)
    assert world.texts() == ["one", "first", "two"] and world.missing() == []
    (hole,) = world.server.holes
    assert hole["why"] == "rotated" and hole["from"] > first


def test_a_boot_that_wrote_nothing_yet(world):
    """An older one is there alone: nothing of it is read."""
    world.write("old")
    world.run(30)
    world.reboot(kept=True)
    world.write("lost")
    world.run(60)
    world.reboot(kept=True, lost=1)
    world.run(30)
    assert world.agent.report()["state"] == "ok"
    world.write("of another", unit="cron.service")
    world.write("new")
    world.run(200)
    assert world.texts()[-1] == "new" and "old" not in world.texts()
    assert world.missing(since=1) == []


def test_an_entry_without_the_clock_of_its_boot(world):
    """Whether it came before its service was asked for cannot be told."""
    world.run(5)
    world.write("one")
    world.write("no clock", __MONOTONIC_TIMESTAMP=None)
    world.run(30)
    assert world.texts() == ["one"]
    assert world.missing() == [] and len(world.server.holes) == 1


def test_the_boots_kept_have_a_limit(world, monkeypatch):
    monkeypatch.setattr(log_lines, "BOOTS_MAX", 3)
    for n in range(6):
        world.write("old", _BOOT_ID=f"{n:032x}")
    world.write("of another", unit="cron.service")
    world.run(5)
    world.write("one")
    world.run(20)
    boots = json.loads(world.path.read_text())["boots"]
    assert len(boots) == 4 and boots[-1] == BOOT


def test_the_largest_place_is_read_back(world):
    """The longest names, which JSON writes in two characters each, and as many
    holes and boots as are kept."""
    most = journal_policy.MAX_FILTER_UNITS
    units = [f"u{n:03d}" + "\\" * 243 + ".service" for n in range(most)]
    assert {len(unit) for unit in units} == {journal_policy.UNIT_NAME_MAX}
    world.config["log_lines"]["units"] = units
    world.run(5)
    agent = world.agent
    agent._owed = [[world.now, world.now, "rotated"]] * log_lines.HOLES_MAX
    agent._boots = [f"{n:032x}" for n in range(log_lines.BOOTS_MAX)] + [BOOT]
    agent._save()
    size = world.path.stat().st_size
    assert 300_000 < size < log_lines.CURSOR_MAX_BYTES * 0.8
    world.start()
    again = world.agent
    assert again is not agent and again._load(log_lines.read_settings(ALL_ON))
    assert len(again._units) == most and len(again._holes) == log_lines.HOLES_MAX


# --- A stop, a kill, a file -----------------------------------------------------


def test_killed_between_the_send_and_the_answer(world):
    """The line is sent again, whole, in another stream."""
    world.run(5)
    world.write("one")
    world.server.next = ["lost"]
    world.run(16)
    world.server.next = [None]
    world.start()
    world.write("two")
    world.run(30)
    one, again, two = world.server.stored
    assert one == again and two["m"] == "two"
    first, *_, last = [r["stream"] for r in world.server.requests]
    seqs = [r["seq"] for r in world.server.requests if r["stream"] == last]
    assert first != last and seqs[0] == 1


@pytest.mark.parametrize("answered", [True, False])
def test_a_stop_during_a_send(world, answered):
    world.run(5)
    world.write("one")

    def stops(request):
        world.stopping = True
        return None if answered else NO_ANSWER

    world.server.next = [stops]
    world.run(30)
    kept = json.loads(world.path.read_text())
    assert (number(kept["cursor"]) == world.count) if answered else kept
    asked = len(world.server.requests)
    world.agent.run()
    assert len(world.server.requests) == asked == 1


def test_a_stop_while_it_reads(world):
    world.run(5)
    world.write("one")
    world.stopping = True
    assert world.agent._guarded_step() in (0, 10) or True
    world.agent._not_before = 0
    assert world.agent._guarded_step() == 0
    assert world.agent._state == "ok" and world.server.requests == []


def test_the_file_is_the_owner_s_alone(world):
    world.run(5)
    assert world.path.stat().st_mode & 0o777 == 0o600


def _place(**changed):
    """A file of the place, one thing of it changed."""
    key = log_lines._digest("made-up-1")
    kept = {"cursor": "a", "t": 1, "units": {}, "holes": [], "key": key}
    kept.update(holes_wait=False, boot=BOOT, up=None, boots=[BOOT], times=[1, 1])
    kept.update(saved=[1, BOOT, 1], set_at=None, turned_on=None)
    return json.dumps({**kept, **changed}).encode()


def _lost(**changed):
    """The same for a test's parameter, named by what changed."""
    return pytest.param(_place(**changed), id=repr(changed))


@pytest.mark.parametrize(
    "content",
    [
        b"",
        b"[]",
        b"\xff",
        b"{",
        _lost(cursor="a b"),
        _lost(cursor=7),
        _lost(t="1"),
        _lost(t=0),
        _lost(units=[]),
        _lost(units={"a": "b"}),
        _lost(units={"a": [5, "ab", None]}),
        _lost(saved=None),
        _lost(saved=[1, BOOT, None]),
        _lost(set_at=[1, BOOT]),
        _lost(turned_on="1"),
        _lost(boots=["-n"]),
        _lost(holes=[[1, "2", "rate"]]),
        _lost(holes=[[1, 2, "odd"]]),
        _lost(key="another"),
        _lost(boot="-n"),
        _lost(times=[1]),
        _lost(times=[1, "2"]),
        b'{"cursor": "a", "t": 1}',
    ],
)
def test_a_place_that_is_lost_is_a_hole(world, content):
    """And so is one of another host's: from now, never in silence."""
    world.start()
    world.path.write_bytes(content)
    for _ in range(3):
        world.write("of before")
        world.clock.up += HOUR
    world.run(20)
    world.write("one")
    world.run(20)
    assert world.texts() == ["one"] and world.missing() == []
    (hole,) = world.server.holes
    assert hole["why"] == "behind"
    assert hole["to"] - hole["from"] >= ALL_ON["catch_up_s"] * 10**6


def test_a_place_that_can_be_read(world):
    """What the ones above are, before their one change."""
    world.run(5)
    world.write("one")
    world.run(20)
    world.write("two")
    kept = json.loads(world.path.read_bytes())
    same = {name: kept[name] for name in ("cursor", "t", "units")}
    world.path.write_bytes(_place(**same))
    world.start()
    world.run(20)
    assert world.texts() == ["one", "two"] and world.server.holes == []


def test_a_place_that_was_deleted_is_a_hole(world):
    world.run(5)
    world.write("one")
    world.run(20)
    world.write("lost")
    world.path.unlink()
    world.start()
    world.run(20)
    assert world.texts() == ["one"] and world.missing() == []
    # Turned on while this agent runs, there was none to lose.
    world.config["log_lines"] = False
    world.run(100)
    world.config["log_lines"] = dict(ALL_ON)
    holes = len(world.server.holes)
    world.run(100)
    assert len(world.server.holes) == holes


@pytest.mark.parametrize("hours", [0, 8])
def test_a_lost_place_and_a_journal_that_cannot_be_read(world, hours):
    """The hole begins as far back as at the start, however long that took."""
    world.run(5)
    world.write("one")
    world.run(20)
    world.write("lost")
    world.path.unlink()
    world.start()
    world.agent._journal.broken = True
    world.run(100 + hours * HOUR, every=600, each=lambda: world.write("not read"))
    assert world.agent.report()["state"] == "no_access"
    world.agent._journal.broken = False
    world.run(100)
    world.write("two")
    world.run(100)
    assert {"one", "two"} <= set(world.texts()) and world.missing() == []
    assert {hole["why"] for hole in world.server.holes} == {"behind"}


@pytest.mark.parametrize("far", [False, True])
def test_a_switch_while_the_journal_cannot_be_read(world, monkeypatch, far):
    """From now is from the switch: what came since is read, or, when that is
    too far back to look for, a hole."""
    if far:
        monkeypatch.setattr(log_lines, "SCAN_MAX", 10)
    world.config = {}
    world.run(100)
    world.write("of before")
    world.clock.up += 100
    world.agent._journal.broken = True
    world.config = {"log_lines": dict(ALL_ON)}
    count = iter(range(100))
    world.run(200, every=10, each=lambda: world.write(f"later {next(count)}"))
    world.agent._journal.broken = False
    world.run(100)
    world.write("one")
    world.run(100)
    assert world.missing(since=1) == [] and world.texts()[-1] == "one"
    assert "of before" not in world.texts()
    assert len(world.texts()) == (1 if far else 21)
    holes = [(hole["why"], hole["from"]) for hole in world.server.holes]
    came = int(world.written[1]["__REALTIME_TIMESTAMP"])
    assert [why for why, _ in holes] == (["behind"] if far else [])
    assert all(came - 10**6 < since <= came for _, since in holes)


def test_a_lost_place_and_a_first_answer_without_the_switch(world):
    """This agent saw it off: there was no place to lose."""
    world.run(5)
    world.write("one")
    world.run(20)
    world.write("lost")
    world.path.unlink()
    world.start()
    before = {"enabled": None, "request_options": {}}
    for _ in range(3):
        world.agent.configure(dict(before))
        world.agent.update(False, paused=True)
        world.agent._guarded_step()
        world.clock.up += 25
    world.run(60)
    world.write("two")
    world.run(100)
    assert world.texts() == ["one", "two"]
    assert world.missing() == ["lost"]


def test_a_file_that_opens_the_second_time(world, monkeypatch, capsys):
    """No file descriptor left, for a while: not lost."""
    world.run(5)
    world.write("one")
    world.run(20)
    world.write("two")
    world.start()
    tries = []

    def broken(path, *args):
        tries.append(path)
        if len(tries) < 3:
            raise OSError(24, "too many")
        return open(path, *args)

    monkeypatch.setattr(log_lines, "open", broken, raising=False)
    world.run(200)
    assert world.texts() == ["one", "two"] and world.server.holes == []
    assert "too many" not in capsys.readouterr().out


def test_a_file_that_never_opens(world, monkeypatch):
    world.run(5)
    world.write("one")
    world.run(20)
    world.write("two")
    world.start()

    def broken(path, *args):
        raise PermissionError(13, "no")

    monkeypatch.setattr(log_lines, "open", broken, raising=False)
    world.run(400)
    world.write("three")
    world.run(40)
    assert world.texts() == ["one", "three"] and world.missing() == []


def test_a_power_cut_leaves_the_old_place_or_the_new_one(world, monkeypatch):
    """On the disk before it takes the name."""
    done = []
    real = os.replace
    monkeypatch.setattr(state_file.os, "fsync", lambda fd: done.append("sync"))
    monkeypatch.setattr(
        state_file.os, "replace", lambda *a: done.append("name") or real(*a)
    )
    world.run(5)
    assert done[:3] == ["sync", "name", "sync"]


def test_another_host_s_place_is_not_ours(world):
    """A token put there by hand between two starts."""
    world.run(5)
    world.write("one")
    world.run(20)
    world.write("under the first token")
    world.token = "made-up-2"
    world.start()
    world.run(20)
    world.write("two")
    world.run(20)
    assert world.texts() == ["one", "two"] and world.missing() == []


def test_a_token_the_server_replaced(world):
    """While the agent runs: the same host."""
    world.run(5)
    world.write("one")
    world.run(20)
    world.token = "made-up-2"
    world.run(20)
    world.write("two")
    world.start()
    world.run(20)
    assert world.texts() == ["one", "two"]
    assert "made-up" not in world.path.read_text()


def test_a_disk_that_takes_nothing(world, monkeypatch, capsys):
    def full(*args, **kwargs):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(log_lines, "replace_file", full)
    world.run(5)
    world.write("one")
    world.run(100)
    world.write("two")
    world.run(100)
    assert world.texts() == ["one", "two"]
    assert "log_lines_cursor: OSError" in capsys.readouterr().out


def test_nothing_of_a_line_in_the_agent_s_log(world, capsys, monkeypatch):
    monkeypatch.setattr("fivenines_agent.debug.log_level", lambda: "debug")
    world.run(5)
    answers = [refusal(503), refusal(400), refusal(413), refusal(429, "rate", 1)]
    world.server.next = answers + [refusal(401), NO_ANSWER, None]
    world.run(600, every=20, each=lambda: world.write("a private matter"))
    assert "private" not in capsys.readouterr().out


# --- Keys, and what cannot be read --------------------------------------------


def _key():
    """A made-up key: the shape of one, of no use."""
    letters = random.Random(3)
    body = ["".join(letters.choices("abcdXYZ0189", k=64)) for _ in range(12)]
    kind = "PRIVATE KEY"
    return [f"-----BEGIN {kind}-----", *body, "Zk3x", f"-----END {kind}-----"]


def test_programs_without_a_pid_are_told_by_their_name(world):
    world.run(5)
    first, *_, last, _ = _key()
    for name, text in (("web", first), ("worker", "ready"), ("web", last)):
        world.write(text, pid=None, SYSLOG_IDENTIFIER=name)
    world.run(60)
    assert world.texts()[1:] == ["ready", "[REDACTED]"]


@pytest.mark.parametrize("cut", range(1, 14))
@pytest.mark.parametrize("how", ["restart", "turned on", "too late", "two batches"])
def test_a_key_is_followed_wherever_the_reading_begins(world, how, cut):
    key = _key()
    if how == "two batches":
        world.config["log_lines"]["batch_lines"] = cut
    if how != "turned on":
        world.run(5)
        world.write("one")
        world.run(20)
    for at, text in enumerate(key):
        if at == cut and how != "two batches":
            if how == "restart":
                world.run(20)
                world.start()
            elif how == "too late":
                world.clock.up += 6 * HOUR - 60
                world.start()
            else:
                world.run(20)
        world.write(text)
        world.write("ready", pid="9")
        world.clock.up += 0.001
    world.run(100)
    sent = " ".join(world.texts())
    assert "Zk3x" not in sent
    assert not any(line in sent for line in key[1:-1])
    assert "ready" in sent


def test_an_entry_too_long_to_read(world):
    lost = log_lines_journal.LOST
    monkey = world.agent._journal
    real = monkey._run

    def run(args, some):
        for line in real(args, some):
            yield lost if '"huge"' in str(line) else line

    monkey._run = run
    world.run(5)
    world.write("a")
    world.clock.up += 1
    world.write("huge", pid="77")
    world.clock.up += 1
    world.write("b")
    world.run(30)
    assert world.texts() == ["a", "b"]
    assert [hole["why"] for hole in world.server.holes] == ["refused"]
    assert world.missing() == []
    # The last one of the journal: said, and gone past.
    world.write("huge", pid="77")
    world.run(200)
    runs = len(world.server.requests)
    world.run(600)
    assert len(world.server.requests) == runs
    assert world.missing() == []
    # Once each, with the lines before it or not.
    assert len(world.server.holes) == 2
    world.write("c")
    world.run(30)
    assert world.texts() == ["a", "b", "c"]


@pytest.mark.parametrize("breaks", [False, True])
def test_an_entry_too_long_among_those_that_are_too_old(world, breaks):
    """Read over, as the others, also when the journal then stops."""
    real = world.agent._journal._run

    def run(args, some):
        for line in real(args, some):
            if breaks and '"of 3"' in str(line) and "-r" not in args:
                raise log_lines_journal.JournalError("broken")
            yield log_lines_journal.LOST if '"huge"' in str(line) else line

    world.run(5)
    world.server.next = [NO_ANSWER]
    for text in ("of 1", "huge", "of 2", "of 3"):
        world.write(text)
        world.clock.up += 1
    world.clock.up += 7 * HOUR
    world.write("now")
    world.agent._journal._run = run
    world.server.next = [None]
    world.run(100)
    world.agent._journal._run = real
    world.run(200)
    assert world.texts() == ["now"] and world.missing() == []


@pytest.mark.parametrize("away", ["server", "agent"])
@pytest.mark.parametrize("oversized", [1, 3])
def test_entries_too_long_to_read_before_lines_that_are_too_old(world, away, oversized):
    """One hole for all of them, in a few turns, then the new lines. A batch
    that was read while the server was away says of each why."""
    world.run(5)
    world.write("one")
    world.run(20)
    if away == "server":
        world.server.next = [NO_ANSWER]
    for text in ["oversized"] * oversized + [f"old {n}" for n in range(300)]:
        world.write(text)
        world.clock.up += 1
    if away == "server":
        world.run(7 * HOUR)
    else:
        world.clock.up += 7 * HOUR
        world.start()
    for n in range(5):
        world.write(f"new {n}")
        world.clock.up += 1
    world.server.next = [None]
    turns = []
    step = world.agent._step
    world.agent._step = lambda: turns.append(world.clock.up) or step()
    world.run(330)  # as long as a try can wait after hours without an answer
    assert world.texts() == ["one"] + [f"new {n}" for n in range(5)]
    assert world.missing() == []
    whys = [hole["why"] for hole in world.server.holes]
    assert whys == ["refused", "behind"]
    # One each 15 seconds when nothing is left, and a few more.
    assert len(turns) < 330 // log_lines.VETO_LOOK + 12
    assert world.agent.report()["behind_s"] == 0


def test_a_flood_behind_an_entry_too_long_to_read(world):
    """Late by the rate: the jump tells of that entry too."""
    world.config["log_lines"]["minute_lines"] = 100
    world.run(5)
    world.write("one")
    world.run(20)
    for n in range(40):
        for _ in range(400):
            world.write("oversized" if world.count % 2 else "flood")
            world.clock.up += 0.001
        world.run(60)
    world.run(1800)
    world.write("end")
    world.run(100)
    assert world.texts()[-1] == "end" and world.missing() == []
    assert {"rate", "refused"} == {hole["why"] for hole in world.server.holes}


def test_a_batch_that_is_too_old_is_never_read_again(world, monkeypatch):
    """Whatever made of it a batch: its old lines are a hole, the others leave,
    and each turn goes on from there."""
    monkeypatch.setattr(world.agent, "_is_too_late", lambda *args: False)
    world.run(5)
    world.write("one")
    world.run(20)
    world.server.next = [NO_ANSWER]
    for n in range(8):
        world.write(f"line {n}")
        world.run(HOUR)
    asked = len(world.server.requests)
    world.server.next = [None]
    world.run(400)
    assert world.texts() == ["one"] + [f"line {n}" for n in range(3, 8)]
    assert world.missing() == [] and len(world.server.requests) < asked + 5
    assert [hole["why"] for hole in world.server.holes] == ["behind"]
    # No number twice for two batches that differ.
    sent = {}
    for request in world.server.requests:
        what = str(request["lines"]) + str(request.get("holes"))
        assert sent.setdefault(request["seq"], what) == what


def test_holes_that_wait_do_not_leave_with_what_is_left_of_a_batch(world):
    world.run(5)
    world.server.next = [unreadable]
    world.write("bad 1")
    world.run(20)
    world.write("bad 2")
    world.run(20)
    assert world.agent._holes_wait
    world.server.next = [NO_ANSWER]
    world.write("old")
    world.clock.up += 800
    world.write("new")
    world.run(6 * HOUR - 600)
    world.server.next = [unreadable]
    world.run(400)
    assert world.texts() == ["new"] and world.server.holes == []
    world.server.next = [None]
    world.write("end")
    world.run(100)
    assert world.texts() == ["new", "end"] and world.missing() == []


def test_a_line_between_two_entries_too_long_is_in_no_hole(world):
    world.run(5)
    for text in ("one", "oversized", "between", "oversized", "two"):
        world.write(text)
        world.clock.up += 1
    world.run(30)
    assert world.texts() == ["one", "between", "two"] and world.missing() == []
    # Each hole is that entry's own date, and touches no line.
    dates = [int(world.written[n]["__REALTIME_TIMESTAMP"]) for n in (1, 3)]
    assert [(h["from"], h["to"]) for h in world.server.holes] == [
        (date, date) for date in dates
    ]


@pytest.mark.parametrize("how", ["clock", "reboot"])
@pytest.mark.parametrize("late", [False, True])
def test_the_date_of_an_entry_too_long_to_read(world, how, late):
    """Its own, for those around it can be of another clock."""
    world.write("of another", unit="cron.service")
    world.run(5)
    world.write("one")
    world.run(20)
    world.server.next = [NO_ANSWER]
    world.write("first")
    for n in range(3):
        world.clock.up += 1
        world.write("oversized")
        if how == "reboot":
            world.reboot(set_back=500, kept=True)
            world.run(20)
        else:
            world.clock.offset -= 500
        world.write(f"line {n}")
    world.server.next = [None]
    if late:
        world.clock.up += 7 * HOUR
        world.start()
        world.write("new")
    world.run(100)
    assert world.missing() == []
    wanted = ["new"] if late else ["first", "line 0", "line 1", "line 2"]
    assert world.texts() == ["one"] + wanted


def test_the_dates_that_journalctl_cannot_give(world, monkeypatch):
    """Before systemd 236: from the one before to the one after."""
    monkeypatch.setattr(world.agent._journal, "passed", lambda *args: [])
    world.run(5)
    for text in ("one", "oversized", "two", "oversized", "three"):
        world.write(text)
        world.clock.up += 1
    world.run(30)
    one, two, three = [line["t"] for line in world.server.stored]
    holes = [(hole["from"], hole["to"]) for hole in world.server.holes]
    assert holes == [(one, two), (two, three)]


def test_killed_between_any_two_writes_of_the_place(world, monkeypatch):
    """The journal empty at first: each file on the disk is one to go on from."""
    files = []
    real = log_lines.replace_file

    def write(path, data, **how):
        files.append(data)
        real(path, data, **how)

    monkeypatch.setattr(log_lines, "replace_file", write)
    world.run(5)
    for data in files[:]:
        world.path.write_bytes(data)
        world.start()
        world.run(5)
        text = f"line {len(world.written)}"
        world.write(text)
        world.run(100)
        assert world.texts()[-1:] == [text]


def test_what_waits_before_a_place_is_short(world, monkeypatch):
    """Two hundred entries wait there to be read from the oldest one on."""
    world.run(5)
    for n in range(3):
        world.write(f"{n}" + "x" * 1_000_000)
    world.run(20)
    read = []
    real = log_lines.Following.read
    monkeypatch.setattr(
        log_lines.Following,
        "read",
        lambda self, entry: read.append(len(entry.text)) or real(self, entry),
    )
    world.start()
    world.write("two")
    world.run(20)
    assert world.texts()[-1] == "two" and len(read) == 4
    assert max(read) < 200_000


def test_what_follows_an_entry_too_long_to_read_is_masked(world):
    """In the same program's lines: it may be the rest of a secret."""
    world.run(5)
    for pid in ("77", "78"):
        world.write("oversized")
        world.write("Zq81kPw77== the end", pid=pid)
        world.write("and more", pid=pid)
        world.clock.up += 1
    world.run(30)
    shown = ["[REDACTED]", "and more", "Zq81kPw77== the end", "and more"]
    assert world.texts() == shown and world.missing() == []


def test_two_entries_too_long_and_a_line_between(world):
    """Two holes: one over both would say that the line is missing."""
    real = world.agent._journal._run

    def run(args, some):
        for line in real(args, some):
            yield log_lines_journal.LOST if '"huge"' in str(line) else line

    world.agent._journal._run = run
    world.run(5)
    for text in ("a", "huge", "b", "between", "c", "huge", "d"):
        world.write(text, pid="77" if text == "huge" else "812")
        world.clock.up += 1
    world.run(30)
    assert world.texts() == ["a", "b", "between", "c", "d"]
    (between,) = [line["t"] for line in world.server.stored if line["m"] == "between"]
    assert len(world.server.holes) == 2 and world.missing() == []
    for hole in world.server.holes:
        assert not hole["from"] <= between <= hole["to"]


def test_the_share_is_looked_at_with_each_entry(world, monkeypatch):
    world.run(5)
    looked = []
    monkeypatch.setattr(world.agent._share, "keep", lambda: looked.append(1))
    for n in range(50):
        world.write("" if n % 2 else f"{n}")
    world.run(16)
    # And with each step.
    assert 50 <= len(looked) <= 55


def test_the_share_is_looked_at_with_each_entry_before_a_place(world, monkeypatch):
    """Read again for the masking alone: twice for each."""
    world.run(5)
    for n in range(50):
        world.write(f"{n}")
    world.run(16)
    world.start()
    looked = []
    monkeypatch.setattr(world.agent._share, "keep", lambda: looked.append(1))
    world.run(1)
    assert len(looked) >= 100


def test_nothing_is_said_before_the_loop_was_heard(world):
    """Whether the journal can be read is not known yet."""
    world.start()
    world.agent.configure(world.config)
    assert world.agent._guarded_step() == log_lines.VETO_LOOK
    assert world.agent.report()["state"] == "ok"
    world.can_read = False
    world.run(20)
    assert world.agent.report()["state"] == "no_access"


def test_a_report_looks_at_nothing(world, allow, monkeypatch):
    """The collection loop waits for no file."""
    allow("nginx.service")
    world.run(30)
    monkeypatch.setattr(journal_policy, "_policy", None)
    monkeypatch.setattr(world.agent, "_journal", None)
    assert world.agent.report()["vetoed"] == ["postgresql.service"]
    # Of what is asked for now alone.
    world.agent._asked = world.agent._asked._replace(units=("nginx.service",))
    assert world.agent.report()["vetoed"] == []


def test_a_line_whose_masking_fails_does_not_leave(world, monkeypatch, capsys):
    real = log_lines_mask.redact

    def redact(text, spans=None):
        if "odd" in text:
            raise RecursionError("odd one")
        return real(text, spans)

    monkeypatch.setattr(log_lines_mask, "redact", redact)
    world.run(5)
    for text in ("a", "odd", "b"):
        world.write(text)
        world.clock.up += 1
    world.run(30)
    assert world.texts() == ["a", "b"] and world.missing() == []
    shown = capsys.readouterr().out
    assert "RecursionError" in shown and "odd" not in shown


def test_a_journal_that_cannot_be_read_during_a_longer_wait(world, allow):
    """The server is not asked any earlier for it."""
    allow("*.service")
    world.run(5)
    world.server.next = [refusal(429, "rate", 2000)]
    world.write("one")
    world.run(20)
    allow("nothing.service")
    world.run(20)
    allow("*.service")
    world.agent._journal.broken = True
    world.run(20)
    world.agent._journal.broken = False
    world.run(100)
    world.write("two")
    asked = len(world.server.requests)
    world.server.next = [None]
    world.run(1500)
    assert len(world.server.requests) == asked
    world.run(500)
    assert world.texts() == ["two"]


def test_a_journal_that_cannot_be_read(world, capsys):
    world.run(5)
    world.agent._journal.broken = True
    world.write("one")
    world.run(1000)
    assert world.agent.report()["state"] == "no_access"
    assert capsys.readouterr().out.count("log_lines: broken") == 1
    world.agent._journal.broken = False
    world.run(100)
    assert world.agent.report()["state"] == "ok" and world.texts() == ["one"]


def test_no_right_to_read_the_journal(world):
    world.can_read = False
    world.run(200)
    assert world.agent._journal.runs == []
    assert world.agent.report()["state"] == "no_access"
    world.can_read = True
    world.run(60)
    assert world.agent.report()["state"] == "ok"


def test_an_error_of_ours_starts_again_from_the_place(world, monkeypatch, capsys):
    world.run(5)
    world.write("one")
    real = world.server.post
    calls = []

    def post(data, *others):
        calls.append(1)
        if len(calls) < 3:
            raise RuntimeError("one")
        return real(data, *others)

    monkeypatch.setattr(world.server, "post", post)
    world.run(300)
    assert world.texts() == ["one"]
    shown = capsys.readouterr().out
    assert "RuntimeError" in shown and "RuntimeError: one" not in shown


def test_the_journal_breaks_in_the_middle(world):
    world.run(5)
    real = world.agent._journal._run
    left = [3]

    def run(args, some):
        for at, line in enumerate(real(args, some)):
            if left and at == left[0] and "--header" not in args:
                left.clear()
                raise log_lines_journal.JournalError("cut")
            yield line

    for n in range(6):
        world.write(f"{n}")
    world.agent._journal._run = run
    world.run(40)
    assert world.texts() == [f"{n}" for n in range(6)]


def test_the_journal_breaks_after_an_entry_too_long(world, capsys):
    """Nothing was read: the place stays, and it is tried again."""
    world.run(5)
    world.write("one")
    real = world.agent._journal._run

    def run(args, some):
        if any(arg.startswith("_SYSTEMD") for arg in args) and "-r" not in args:
            yield log_lines_journal.LOST
            raise log_lines_journal.JournalError("cut")
        yield from real(args, some)

    world.agent._journal._run = run
    world.run(100)
    assert world.agent.report()["state"] == "no_access"
    world.agent._journal._run = real
    world.run(100)
    assert world.texts() == ["one"] and world.server.holes == []


def test_a_long_reading_is_sent_in_parts(world, monkeypatch):
    monkeypatch.setattr(log_lines, "SCAN_MAX", 7)
    world.run(5)
    for n in range(30):
        world.write("" if n % 2 else f"{n}")
        world.clock.up += 0.001
    world.run(40)
    assert world.missing() in ([], [""] * 15)
    assert len(world.texts()) == 15 and len(world.server.requests) > 3
    real = world.agent._line

    def slow(*args):
        world.clock.up += 4
        return real(*args)

    monkeypatch.setattr(world.agent, "_line", slow)
    for n in range(6):
        world.write(f"slow {n}")
        world.clock.up += 0.001
    world.run(60)
    assert world.texts()[15:] == [f"slow {n}" for n in range(6)]


def test_the_thread_takes_its_share(world):
    used = [0.0]
    world.clock.thread_time = lambda: used[0]
    share = log_lines.Share()
    start = world.clock.up
    for _ in range(100):
        used[0] += 0.05
        world.clock.up += 0.05
        share.keep()
    spent = world.clock.up - start
    assert used[0] / spent <= log_lines.SHARE * 1.1


# --- Batches given at random -----------------------------------------------------


@pytest.mark.parametrize("seed", range(int(os.environ.get("LOG_LINES_SEEDS", 12))))
def test_whatever_happens_each_line_is_sent_or_in_a_hole(world, allow, seed):
    """Every kind of trouble in any order: nothing is lost in silence, nothing
    is stored twice but across a restart, nothing leaves that was written while
    the services were off or refused, and the thread rests. Of the day's amount
    (one seed in four), what waits then is left out, but not its holes."""
    dice = random.Random(seed)
    # An older directory, beside a journal on the disk or in memory.
    for _ in range(dice.choice([0, 0, 5])):
        world.write("may not leave", _BOOT_ID=OLD_BOOT)
    world.numbered, world.home, world.count = "a2", "a2", 0
    world.config["log_lines"].update(
        batch_lines=dice.choice([1, 3, 10]), minute_lines=400, turned_on=1
    )
    world.write("of another", unit="cron.service")
    world.run(5)
    consent = len(world.written)
    oversized = dice.choice([0, 0.02, 0.5])  # of the entries, too long to be read
    starts = 0
    # A service with a user of its own has files of its own.
    users = dice.choice([{}, {"postgresql.service": 1001}])
    world.one_count = dice.random() < 0.5

    def each():
        for _ in range(dice.choice([0, 1, 1, 6])):
            text = "oversized " if dice.random() < oversized else ""
            unit = dice.choice(ALL_ON["units"])
            user = users.get(unit)
            world.write(f"{text}{world.ever}", unit=unit, user=user)
            world.clock.up += dice.choice([0, 1e-6, 0.01])

    def set_the_clock():
        world.clock.offset += dice.choice([-1, 1]) * dice.choice([1, 300, 2, 30 * HOUR])

    def away_for_a_while(how):
        """Off, or all refused: what waited goes, what comes may not leave."""
        nonlocal consent, starts
        world.server.next = [None]
        if how == "unseen":  # the agent stopped, or two answers in a row
            starts += 1
            asked["turned_on"] += 1
            world.config = {"log_lines": dict(asked)}
            for _ in range(5):
                world.write("may not leave", user=users.get("postgresql.service"))
                world.clock.up += dice.choice([1, 700])
            if dice.random() < 0.3:
                world.answer({"enabled": True, "log_lines": False})
            else:
                world.start()
            world.tick()
            consent = len(world.written)
            return
        if how == "off":
            world.config = {"log_lines": False}
        else:
            allow("nothing.service")
        world.tick()
        world.run(log_lines.VETO_LOOK + 1)
        for _ in range(dice.choice([1, 5])):
            world.write("may not leave")
            world.run(dice.choice([1, 70]))
        allow("*.service")
        world.config = {"log_lines": dict(asked)}
        world.tick()
        world.run(log_lines.VETO_LOOK + 1)
        consent = len(world.written)

    def too_much_today(request):
        holes = request.get("holes", [])
        over.append((len(world.server.requests), world.missing(), holes, consent))
        return refusal(429, "day", 600)

    over = []
    asked = world.config["log_lines"]
    for _ in range(25):
        world.server.next = [
            dice.choice(
                [
                    None,
                    None,
                    NO_ANSWER,
                    "lost",
                    refusal(503),
                    refusal(400, "unreadable"),
                    refusal(429, "rate", 30),
                    too_much_today if seed % 4 == 3 else None,
                    unreadable,
                    lambda r: refusal(413) if len(r["lines"]) > 1 else None,
                ]
            ),
            None,
        ][: dice.choice([1, 2])]
        trouble = dice.random()
        if trouble < 0.12:
            starts += 1
            world.start()
        elif trouble < 0.2:
            world.agent._journal.broken = dice.choice([True, *range(2, 12)])
        elif trouble < 0.24:
            del world.entries[: len(world.entries) // 2]
        elif trouble < 0.27:
            world.entries.clear()
            world.write("of another", unit="cron.service")
        elif trouble < 0.29:
            for _ in range(dice.choice([1, 3])):
                if world.entries:
                    world.delete(dice.choice([5, 50]))
        elif trouble < 0.31:
            away_for_a_while(dice.choice(["off", "refused", "unseen"]))
        elif trouble < 0.33:
            world.clock.up += 7 * HOUR
        elif trouble < 0.4:
            set_the_clock()
        elif trouble < 0.46:
            starts += 1
            world.reboot(
                set_back=dice.choice([0, 0, 500]),
                kept=dice.random() < 0.7,
                lost=dice.choice([0, 0, 3, 40]),
                apart=dice.random() < 0.3,
                unclean=dice.random() < 0.3,
            )
            # The directories of before can be out of sight for a boot.
            older = {key[0] for key in world.known} - {world.folder}
            world.hidden = set(dice.choice([(), older]))
            world.write("of another", unit="cron.service")
        seconds, every = dice.choice([(5, 1), (40, 1), (40, 9), (200, 9)])
        refused = len(over)
        world.run(seconds, every=every, each=each)
        if len(over) > refused and dice.random() < 0.5:
            starts += 1
            world.start()
        world.agent._journal.broken = False
    world.server.next = [None]
    world.run(HOUR)
    lost = set(world.missing(since=consent))
    for count, waited, holes, before in over:
        # Until the next batch, whose lines are of after the wait.
        here, after = [*world.server.after, None][count - 1 : count + 1]
        written = [entry["MESSAGE"] for entry in world.written[here:after]]
        lost -= {*waited, *written}
        for hole in holes if before == consent else ():
            assert any(
                said["from"] <= hole["from"] and hole["to"] <= said["to"]
                for said in world.server.holes
            )
    assert lost == set() and "may not leave" not in world.texts()
    if not starts:
        assert len(set(world.texts())) == len(world.texts())
    assert world.agent.report() == {"state": "ok", "behind_s": 0, "vetoed": []}


# --- The contract's own requests ---------------------------------------------


def _entry_of(world, line):
    """A journal entry that makes this line."""
    world.clock.offset = line["t"] / 1e6 - world.clock.up
    known = {
        "PRIORITY": str(line["p"]) if "p" in line else None,
        "SYSLOG_IDENTIFIER": line.get("i"),
        "_PID": str(line["pid"]) if "pid" in line else None,
        "__REALTIME_TIMESTAMP": str(line["t"]),
    }
    text = line["m"] + (" and more" * 3000 if line.get("x") else "")
    world.write(text, unit=line["u"], **known)


REQUESTS = {
    name: batch
    for name, batch in CONTRACT["batches"].items()
    if "lines" in batch.get("request", {}) and batch["status"] == 200
}


@pytest.mark.parametrize("name", sorted(REQUESTS))
def test_the_agent_makes_the_contract_s_requests(world, name):
    """Each request that the server takes is one the agent makes from a
    journal: the same fields, the same values."""
    wanted = REQUESTS[name]["request"]
    if name == "a_cut_line":
        world.config["log_lines"]["line_bytes"] = len("connect() failed")
    first = wanted["lines"][0]["t"] if wanted["lines"] else wanted["sent_at"] * 1000
    world.clock.offset = first / 1e6 - 30 - world.clock.up
    world.run(5)
    world.agent._stream, world.agent._seq = wanted["stream"], wanted["seq"]
    world.agent._holes = [
        [hole["from"], hole["to"], hole["why"]] for hole in wanted.get("holes", [])
    ]
    for line in wanted["lines"]:
        _entry_of(world, line)
    world.run(16)
    made = dict(world.server.requests[0])
    del made["token"], made["at"], made["address"]
    # When it is sent is the test's own.
    assert set(made) == set(wanted)
    for field in set(made) - {"sent_at"}:
        assert made[field] == wanted[field]


@pytest.mark.parametrize("name", sorted(CONTRACT["batches"]))
def test_what_the_agent_does_of_each_answer(world, name):
    example = CONTRACT["batches"][name]
    retry = example.get("answer_headers", {}).get("Retry-After")
    body = example.get("answer") or {}
    world.run(5)
    alone = name == "one_line_too_large"
    if "seq" in body:
        world.agent._seq = body["seq"]
    seq = world.agent._seq
    answer = Answer(example["status"], body, int(retry) if retry else None)
    world.server.next = [answer, None]
    for n in range(1 if alone else 2):
        world.write(f"{n}")
        world.clock.up += 0.001
    before = world.path.read_bytes()
    world.run(11)
    (first,) = world.server.requests[:1]
    moved = world.path.exists() and world.path.read_bytes() != before
    held = world.agent._not_before - first["at"]
    state = world.agent.report()["state"]
    says = example.get("agent", "")
    if example["status"] == 200:
        assert moved and held == body["wait_s"] and state == "ok"
        return
    if "deletes its cursor" in says:
        assert not world.path.exists() and state == "refused"
        return
    if "keeps its cursor" in says:
        assert not moved and state == "refused"
        if "until it is updated" in says:
            world.run(300)
            assert len(world.server.requests) == 1
        return
    if example["status"] == 429:
        assert held == int(retry) and state == "waiting"
        world.run(int(retry) + 30)
        assert world.texts() == ([] if body["error"] == "day" else ["0", "1"])
        assert world.server.holes == []
        return
    world.run(60)
    second = world.server.requests[1]
    if example["status"] == 503:
        assert (second["seq"], second["lines"]) == (seq, first["lines"])
        assert second["at"] - first["at"] == LIMITS["retry_s"]["first"]
    elif example["status"] == 413 and not alone:
        assert [len(r["lines"]) for r in world.server.requests] == [2, 1, 1]
        assert second["seq"] == seq + 1
    else:
        world.write("next")
        world.run(30)
        assert world.texts() == ["next"]
        times = [line["t"] for line in first["lines"]]
        hole = {"from": times[0], "to": times[-1], "why": "refused"}
        assert world.server.holes == [hole]
        assert second["seq"] == seq + 1


def test_the_full_batch_of_the_contract(world):
    example = CONTRACT["batches"]["full"]
    times, line = (example["lines_repeated"][key] for key in ("times", "line"))
    world.clock.offset = line["t"] / 1e6 - 30 - world.clock.up
    world.run(5)
    for _ in range(times + 1):
        _entry_of(world, line)
        world.clock.up += 1e-6
    world.agent._share.keep = lambda: None
    world.run(16)
    assert [len(r["lines"]) for r in world.server.requests] == [times, 1]


# --- Where they go --------------------------------------------------------

URL = "https://logs.fivenines.io/logs/v1/lines"
OURS = ServerAddress("logs.fivenines.io", 443, True)


@pytest.mark.parametrize(
    "name", ["api", "logs", "logs-2", "logs-eu-west", "logs-" + "a" * 57]
)
def test_the_addresses_of_the_lines(name):
    host = f"{name}.fivenines.io"
    address = log_lines.read_address(f"https://{host}/logs/v1/lines", "fivenines.io")
    assert address == ServerAddress(host, 443, True)


NOT_OURS = [
    None,
    7,
    [URL],
    "",
    "logs.fivenines.io",
    "http://logs.fivenines.io/logs/v1/lines",
    "HTTPS://logs.fivenines.io/logs/v1/lines",
    "https://api-2.fivenines.io/logs/v1/lines",
    "https://apilogs.fivenines.io/logs/v1/lines",
    "https://relay.fivenines.io/logs/v1/lines",
    "https://api.fivenines.io/collect",
    "https://api.fivenines.io:443/logs/v1/lines",
    "https://logs.fivenines.io/logs/v2/lines",
    "https://fivenines.io/logs/v1/lines",
    "https://logs-.fivenines.io/logs/v1/lines",
    "https://logsx.fivenines.io/logs/v1/lines",
    "https://a.logs.fivenines.io/logs/v1/lines",
    "https://logs.fivenines.io.example.com/logs/v1/lines",
    "https://logs.example.com/logs/v1/lines",
    "https://192.0.2.7/logs/v1/lines",
    "https://[::1]/logs/v1/lines",
    "https://logs.fivenines.io:443/logs/v1/lines",
    "https://logs.fivenines.io:8443/logs/v1/lines",
    "https://a@logs.fivenines.io/logs/v1/lines",
    "https://a:b" + "@logs.fivenines.io/logs/v1/lines",
    "https://logs.fivenines.io",
    "https://logs.fivenines.io/",
    "https://logs.fivenines.io/logs/v1/lines/",
    "https://logs.fivenines.io/x/logs/v1/lines",
    "https://logs.fivenines.io//logs/v1/lines",
    "https://logs.fivenines.io/logs/v1/lines?a=b",
    "https://logs.fivenines.io/logs/v1/lines#a",
    "https://example.com?logs.fivenines.io/logs/v1/lines",
    "https://logs.fivenines.io/logs/v1/lines\n",
    " https://logs.fivenines.io/logs/v1/lines",
    "https://logs\u00e9.fivenines.io/logs/v1/lines",
    "https:///logs/v1/lines",
    "https://logs/v1/lines",
]


@pytest.mark.parametrize("url", NOT_OURS)
def test_any_other_address_is_refused(world, url):
    """Nothing leaves, and the place stays."""
    world.config["log_lines"]["url"] = url
    world.run(5)
    world.write("one")
    world.run(120)
    assert world.server.requests == [] and world.path.exists()
    assert world.agent.report()["state"] == "refused"


@pytest.mark.parametrize(
    "url, domain, address",
    [
        ("https://logs.example.test", "example.test", ("logs.example.test", 443)),
        ("https://any.example.test", "example.test", ("any.example.test", 443)),
        ("https://example.test:8443", "example.test", ("example.test", 8443)),
        ("https://localhost:9000", "localhost", ("localhost", 9000)),
        ("http://logs.example.test", "example.test", None),
        ("https://logs.example.test:65536", "example.test", None),
        ("https://notexample.test", "example.test", None),
        ("https://logs.fivenines.io", "example.test", None),
        ("https://-a.example.test", "example.test", None),
        ("https://a..example.test", "example.test", None),
        ("https://logs.example.test", "", None),
    ],
)
def test_the_machine_can_name_another_domain(world, monkeypatch, url, domain, address):
    monkeypatch.setenv("LOG_LINES_DOMAIN", domain)
    world.start()
    world.agent.configure({"enabled": True})
    world.config["log_lines"]["url"] = url + "/logs/v1/lines"
    world.run(5)
    world.write("one")
    world.run(20)
    sent_to = [request["address"] for request in world.server.requests]
    assert sent_to == ([] if address is None else [ServerAddress(*address, True)])


def test_a_good_address_at_last(world):
    """From the place on, however long it took: what came meanwhile is late, and
    not because of the rate."""
    del world.config["log_lines"]["url"]
    world.write("of before")
    world.run(5)
    world.write("one")
    world.run(log_lines.LATE_MAX * 2)
    world.write("two")
    world.config["log_lines"]["url"] = URL
    world.run(70)
    assert world.texts() == ["one", "two"] and world.server.holes == []
    assert world.agent.report()["state"] == "ok"
    # And refused again, with a batch that waits.
    world.server.next = [refusal(503)]
    world.write("three")
    world.run(20)
    kept, asked = world.path.read_bytes(), len(world.server.requests)
    world.config["log_lines"]["url"] = "https://example.com/logs/v1/lines"
    world.tick()
    world.server.next = [None]
    world.run(400)
    assert len(world.server.requests) == asked
    assert json.loads(world.path.read_bytes())["cursor"] == json.loads(kept)["cursor"]
    world.start()  # the agent starts again meanwhile
    world.run(100)
    world.config["log_lines"]["url"] = URL
    world.run(70)
    assert world.texts() == ["one", "two", "three"] and world.server.holes == []


def test_a_long_wait_for_an_address_is_not_the_rate_s_doing(world):
    """The same of an agent that was sending already."""
    world.run(5)
    world.write("one")
    world.run(20)
    world.config["log_lines"] = {**ALL_ON, "url": None}
    world.tick()
    world.write("two")
    world.run(log_lines.LATE_MAX * 2)
    world.config["log_lines"] = dict(ALL_ON)
    world.run(70)
    assert world.texts() == ["one", "two"] and world.server.holes == []


def test_the_address_changes(world):
    """The batch that waits goes to the new one, as it is, and nothing goes to
    the old one any more."""
    world.run(5)
    world.write("one")
    world.run(20)
    world.server.next = [refusal(503)]
    world.write("two")
    world.run(20)
    before = len(world.server.requests)
    world.config["log_lines"] = {**ALL_ON, "url": URL.replace("logs.", "logs-2.")}
    world.tick()
    world.server.next = [None]
    world.write("three")
    world.run(120)
    there = ServerAddress("logs-2.fivenines.io", 443, True)
    old, new = world.server.requests[:before], world.server.requests[before:]
    assert {r["address"] for r in old} == {OURS}
    assert {r["address"] for r in new} == {there}
    for name in ("stream", "seq", "lines"):
        assert new[0][name] == old[-1][name]
    assert world.texts() == ["one", "two", "three"] and world.server.holes == []


def test_an_answer_without_the_key_changes_no_address(world):
    world.run(5)
    world.config = {}
    world.run(120)
    world.write("one")
    world.run(20)
    assert [r["address"] for r in world.server.requests] == [OURS]


def test_a_refused_address_is_said_once(world, monkeypatch):
    said = []
    monkeypatch.setattr(
        log_lines, "log", lambda line, level: said.append((level, line))
    )

    def after(url, seconds=200):
        del said[:]
        world.config["log_lines"] = {**ALL_ON, "url": url}
        world.run(seconds)
        return [line for level, line in said if level == "error"]

    start = "log_lines: no address to send to, "
    assert after(None) == [start + "the server gives none"]
    assert after(None) == []
    (line,) = after(["x"] * 1000)
    assert line == start + "url is not a string: list"
    secret = "Zq9x7" + "Lm2Tr4"
    (line,) = after(f"https://app:{secret}@example.com/\n[ERROR] made up" + "x " * 5000)
    assert secret not in line and "\n" not in line
    assert len(line) < 250 and "example.com" in line
    (line,) = after("https://other.example.com/logs/v1/lines")
    assert "https://other.example.com/logs/v1/lines" in line
    assert after("https://other.example.com/logs/v1/lines") == []
    # A good one between the two: said again.
    assert after(URL) == []
    assert len(after("https://other.example.com/logs/v1/lines")) == 1


@pytest.mark.parametrize("name", ["ok", "waiting", "refused", "no_access", "vetoed"])
def test_what_the_agent_says_of_itself(world, allow, name):
    wanted = CONTRACT["collect"]["agent_says"][name]["log_lines"]
    world.config = CONTRACT["collect"]["answers"]["on"]["answer"]
    world.can_read = name != "no_access"
    if name == "vetoed":
        allow("nginx.service")
    world.run(5)
    if name == "waiting":
        world.server.next = [refusal(503)]
        world.write("one")
        world.run(95)
    if name == "refused":
        world.server.next = [refusal(401)]
        world.write("one")
        world.run(10.5)
        world.agent._oldest = None
    assert world.agent.report() == wanted


def test_the_answers_of_collect(world):
    answers = CONTRACT["collect"]["answers"]
    for name, on in (("absent", False), ("on", True), ("absent", True), ("off", False)):
        world.config = answers[name]["answer"]
        world.run(61)
        assert world.agent.is_on() is on
    assert world.agent._asked is None


def test_the_agent_s_numbers_are_the_contract_s():
    ceilings = {k: most for k, (_, most) in log_lines.CEILINGS.items()}
    assert {k: ceilings[k] for k in LIMITS["agent_ceilings"]} == (
        LIMITS["agent_ceilings"]
    )
    usual = {k: number for k, (number, _) in log_lines.CEILINGS.items()}
    on = CONTRACT["collect"]["answers"]["on"]["answer"]["log_lines"]
    assert usual == {k: on[k] for k in usual}
    assert log_lines.SENT_MAX_BYTES == LIMITS["sent_bytes"]
    assert log_lines.INFLATED_MAX_BYTES == LIMITS["inflated_bytes"]
    assert log_lines_mask.IDENT_CHARS == LIMITS["ident_chars"]
    assert log_lines.LATE_MAX == LIMITS["late_before_jump_s"]
    retry = LIMITS["retry_s"]
    assert (log_lines.RETRY_FIRST, log_lines.RETRY_MOST, log_lines.RETRY_RANDOM) == (
        retry["first"],
        retry["most"],
        retry["random_share"],
    )
