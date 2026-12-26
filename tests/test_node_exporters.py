"""The node_exporters an agent reads for its neighbours: the contract
replayed, whose turn it is, and what leaves.

tests/fixtures/node_exporter_contract_payload.json is the server's
spec/fixtures/node_exporter_contract_payload.json, byte for byte, from
fivenines_server 46c30ed524: a change goes there first, then is copied here."""

import copy
import gzip
import heapq
import itertools
import json
import math
import os
import random
import string
import sys
import threading
import time
import uuid
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from fivenines_agent import agent as agent_module
from fivenines_agent import (
    check_scheduler,
    node_exporter_read,
    node_exporters,
    server_address,
)
from fivenines_agent.agent import Agent
from fivenines_agent.check_scheduler import CheckScheduler, Finished
from fivenines_agent.node_exporter_read import Answer
from fivenines_agent.node_exporters import NodeExporters
from fivenines_agent.server_address import load_env_file
from fivenines_agent.synchronization_queue import SynchronizationQueue
from fivenines_agent.synchronizer import QueuedPayload
from tests.exporter_server import ExporterServer, certificate, ok
from tests.test_agent_update_wiring import make_agent, run_one_tick
from tests.test_check_scheduler import idle
from tests.test_uptime_checks import whole_seconds

CONTRACT = json.loads(
    (
        Path(__file__).parent / "fixtures" / "node_exporter_contract_payload.json"
    ).read_text("utf-8")
)
CONFIG = CONTRACT["config"]
COMMON = CONFIG["node_exporter_families"]
SOON = 5
GOOD = Answer("scraped", samples={"node_load1": {"labels": [], "rows": [(1,)]}})
SILENT = Answer("failed", "timeout")
SECRETS = ("hunter2", "tok-abc", "10.9.8.7", "secret-host", "X-Secret")


@pytest.fixture
def exporters(monkeypatch):
    monkeypatch.delenv(node_exporters.NODE_EXPORTER_SWITCH, raising=False)
    one = NodeExporters()
    yield one
    one.forget()


@pytest.fixture
def answers(monkeypatch):
    """Reads that touch no network: host -> Answer, or a function; GOOD by
    default. `read` lists the hosts read."""
    told = {}
    told["read"] = []

    def read(_reader, target, _address):
        told["read"].append(target.host)
        answer = told.get(target.host, GOOD)
        return answer() if callable(answer) else answer

    monkeypatch.setattr(node_exporters.Reader, "read", read)
    return told


def entry(name="a", host="10.0.0.1", **changes):
    return {
        "id": name,
        "version": "1",
        "scheme": "http",
        "host": host,
        "port": 9100,
        "path": "/metrics",
        "interval": 60,
        "timeout": 10,
        "verify_ssl": True,
        **changes,
    }


def results(exporters, tick=None, wait=SOON):
    """What leaves with a tick, every read of every lane ended."""
    end = time.monotonic() + wait
    for lane in (exporters._live, exporters._silent, exporters._test):
        while any(slot.busy() for slot in list(lane._slots.values())):
            assert time.monotonic() < end
            time.sleep(0.002)
    tick = time.monotonic() if tick is None else tick
    return exporters.results(tick, 0, lambda: False)


def turn(exporters, entries, tick, common=("node_load1",), every=60):
    exporters.begin(entries, list(common), tick, every)
    return results(exporters, tick)


def told(sent):
    return [(one["id"], one["outcome"], one.get("error")) for one in sent]


# --- The contract ------------------------------------------------------------


def alike(sent, expected):
    """`sent` as the contract writes it, but for what changes at each run."""
    sent, expected = json.loads(json.dumps(sent)), copy.deepcopy(expected)
    for one in (sent, expected):
        assert uuid.UUID(one.pop("run"))
        assert isinstance(one.pop("offset_ms"), int)
        assert isinstance(one.pop("duration_ms"), int)
        assert isinstance(one.pop("before_age_ms", 0), int)
        one.pop("presented_fingerprint", None)
    assert sent == expected


@pytest.fixture(scope="module")
def cert(tmp_path_factory):
    path = tmp_path_factory.mktemp("tls") / "server.pem"
    return path, certificate(path, "web-02.lan")


def silence(connection):
    connection.recv(1)


def scenario(name):
    return CONTRACT["scenarios"][name]["payload"]["node_exporters"]


@pytest.mark.parametrize("name", ["first_read", "normal", "test_answer"])
def test_the_contract_is_replayed(name, exporters, cert, monkeypatch):
    """The config's own entries, credentials included, but for where they
    lead."""
    monkeypatch.setattr(node_exporter_read.certifi, "where", lambda: str(cert[0]))
    monkeypatch.setattr(check_scheduler, "resolve", lambda _name: "127.0.0.1")
    once = name == "test_answer"
    target = CONFIG["node_exporter_targets"][1 if once else 0]
    pages = CONTRACT["scenarios"][name]
    with ExporterServer(None, None if once else cert[0]) as server:
        target = {**target, "port": server.port, "host": "web-02.lan"}
        now = whole_seconds()
        for at, page in enumerate((pages.get("before_page"), pages["page"])):
            if page is not None:
                server.answer = ok(CONTRACT["pages"][page].encode())
                exporters.begin([target], COMMON, now + 60 * at, 60)
                sent = results(exporters)
    (one,) = sent
    alike(one, scenario(name)[0])
    assert ("before_age_ms" in one) is (name == "normal")


@pytest.mark.parametrize(
    "name", [name for name in CONTRACT["scenarios"] if name.startswith("failed_")]
)
def test_each_failure_of_the_contract(name, exporters, cert, monkeypatch):
    error = name.removeprefix("failed_")
    changes = {}
    answer, certificate_file = b"", None
    if error == "timeout":
        changes["timeout"] = 1
        # Long enough that the agent gives up first.
        answer = silence
    elif error == "auth_failed":
        answer = b"HTTP/1.1 401 Unauthorized\r\n\r\n"
    elif error == "http_error":
        answer = b"HTTP/1.1 302 Found\r\nLocation: /elsewhere\r\n\r\n"
    elif error == "not_node_exporter":
        answer = ok(b"# TYPE pg_up gauge\npg_up 1\n")
    elif error == "too_large":
        # Long lines: the size counts, and 700,000 short ones take most of the
        # test's 5 seconds where the coverage is measured.
        answer = ok(b"node_load1 1\n" + (b"# " + b"x" * 1_000 + b"\n") * 9_000)
    elif error == "tls_error":
        changes["scheme"] = "https"
        certificate_file = cert[0]
    elif error == "dns_failed":
        changes["host"] = "nobody.invalid"

        def unknown(_name):
            # Its number is not the same on every system.
            number = check_scheduler.socket.EAI_NONAME
            raise check_scheduler.socket.gaierror(number, "unknown")

        monkeypatch.setattr(check_scheduler, "resolve", unknown)
    server = ExporterServer(answer, certificate_file)
    with server:
        if error == "refused":
            server.__exit__()
        (expected,) = scenario(name)
        ids = {"name": expected["id"], "version": expected["version"]}
        target = entry(**{"host": "127.0.0.1", "port": server.port, **ids, **changes})
        (one,) = turn(exporters, [target], time.monotonic(), COMMON)
    alike(one, expected)
    if error == "tls_error":
        shown = one["presented_fingerprint"]
        assert len(shown) == len(expected["presented_fingerprint"])


def test_what_is_not_scraped(exporters, answers, monkeypatch):
    """over_budget, over_limit, invalid_target and agent_error."""
    held = threading.Event()

    def broken():
        raise OSError(24, "too many open files")

    answers["10.0.0.2"] = broken
    answers["10.0.0.3"] = lambda: held.wait(SOON) and GOOD
    monkeypatch.setattr(node_exporters, "MAX_TARGETS", 3)
    entries = [
        entry("invalid", host="169.254.169.254"),
        entry("broken", host="10.0.0.2"),
        entry("slow", host="10.0.0.3"),
        entry("over", host="10.0.0.4"),
    ]
    now = whole_seconds()
    exporters.begin(entries, COMMON, now, 60)
    exporters.begin(entries, COMMON, now + 60, 60)
    held.set()
    sent = {one["error"]: one for one in results(exporters) if "error" in one}
    for error, one in sent.items():
        (expected,) = scenario(f"not_scraped_{error}")
        alike(one, {**expected, "id": one["id"], "version": "1"})
    assert {error: one["id"] for error, one in sent.items()} == {
        "invalid_target": "invalid",
        "agent_error": "broken",
        "over_budget": "slow",
        "over_limit": "over",
    }
    assert "10.0.0.4" not in answers["read"]


# --- The config --------------------------------------------------------------


def test_a_hostile_config_costs_no_other_target_its_turn(exporters, answers, capsys):
    common = [*COMMON, *(f"node_{n}" for n in range(200)), None, 7]
    hostile = [
        None,
        7,
        [],
        {},
        {"id": "x"},
        entry(3),
        entry("", host="10.0.0.9"),
        entry("x" * 65),
        entry("v", version=None),
        entry("nan", interval=math.nan),
        entry("inf", interval=math.inf),
        entry("zero", interval=0),
        entry("text", interval="60"),
        entry("big", interval=10**400),
        entry("host", host={"a": 1}),
        entry("own", families=["go_goroutines"]),
        entry("login", basic_auth={"username": "a", "password": "hunter2"}),
        entry("good", host="10.0.0.2"),
        entry("good", host="10.0.0.3"),
    ]
    sent = told(turn(exporters, hostile, 1000.0, common))
    invalid = ("nan", "inf", "zero", "text", "big", "host", "own", "login")
    assert sorted(sent) == sorted(
        [("good", "scraped", None)]
        + [(name, "not_scraped", "invalid_target") for name in invalid]
    )
    assert answers["read"] == ["10.0.0.2"]
    said = capsys.readouterr().out
    assert "of 19 entries, 10 dropped" in said and "8 refused" in said
    assert "hunter2" not in said and "10.0.0" not in said
    # Once per change.
    turn(exporters, hostile, 1060.0, common)
    assert "entries" not in capsys.readouterr().out


def test_no_families_at_all(exporters, answers):
    for common in (None, [], "node_load1"):
        exporters.forget()
        exporters.begin([entry()], common, 1000.0, 60)
        (one,) = results(exporters)
        assert one["error"] == "invalid_target"


def test_the_limits_of_the_list(exporters, answers):
    targets = [entry(f"t{n}") for n in range(301)]
    tests = [entry(f"o{n}", once=True, interval=None) for n in range(301)]
    sent = told(turn(exporters, targets + tests, 1000.0))
    over = [name for name, _outcome, error in sent if error == "over_limit"]
    assert sorted(over) == ["o300", "t300"]
    assert len(sent) == 602
    # Ten thousand entries: the first ones only.
    many = [entry(f"m{n}") for n in range(10_000)]
    sent = turn(exporters, many, 2000.0)
    assert len(sent) == node_exporters.MAX_ENTRIES


@pytest.mark.parametrize("value", ["off", "0", " False ", "NO"])
def test_the_local_switch(exporters, answers, monkeypatch, capsys, value):
    exporters.begin([entry("before")], ["node_load1"], 900.0, 60)
    results(exporters)
    answers["read"].clear()
    monkeypatch.setenv("NODE_EXPORTER_TARGETS", value)
    entries = [entry("before"), entry("a"), entry("b", once=True), entry("c", port=0)]
    sent = turn(exporters, entries, 1000.0)
    assert sorted(told(sent)) == [
        (name, "not_scraped", "switched_off") for name in ("a", "b", "before", "c")
    ]
    assert answers["read"] == []
    assert (
        "NODE_EXPORTER_TARGETS is off or cannot be read, 4 entries"
        in capsys.readouterr().out
    )
    # On again: they are read at their next turn.
    monkeypatch.setenv("NODE_EXPORTER_TARGETS", "on")
    turn(exporters, entries[:2], 1060.0)
    assert len(answers["read"]) == 2


@pytest.mark.parametrize(
    "line, on",
    [
        (b"NODE_EXPORTER_TARGETS=off", False),
        # As Windows PowerShell 5.1 writes the file.
        (b"\xef\xbb\xbfNODE_EXPORTER_TARGETS=off", False),
        (b"\xef\xbb\xbfNODE_EXPORTER_TARGETS=on", True),
        (b"NODE_EXPORTER_TARGETS=disabled", False),
        (b"NODE_EXPORTER_TARGETS=ofF # not here", False),
        (b"NODE_EXPORTER_TARGETS=", True),
        (b"NODE_EXPORTER_TARGETS=True", True),
        (b"OTHER=off", True),
        (b"# NODE_EXPORTER_TARGETS=off", True),
        (b"NODE_EXPORTER_TARGETS_OLD=off", True),
        # Lines that python-dotenv drops when the mark comes first.
        (b"\xef\xbb\xbfexport NODE_EXPORTER_TARGETS=off", False),
        (b"\xef\xbb\xbf NODE_EXPORTER_TARGETS=off", False),
        (b"\xef\xbb\xbf'NODE_EXPORTER_TARGETS'=off", False),
        (b"\xef\xbb\xbfexport NODE_EXPORTER_TARGETS=on", True),
        (b"\xef\xbb\xbfOTHER=1\nNODE_EXPORTER_TARGETS=off", False),
        # It is named, and nobody can read what for.
        (b"NODE_EXPORTER_TARGETS", False),
        (b"NODE_EXPORTER_TARGETS: off", False),
        (b"NODE_EXPORTER_TARGETS off", False),
        (b'NODE_EXPORTER_TARGETS="off', False),
        (b'"NODE_EXPORTER_TARGETS=off"', False),
        (b"\xef\xbb\xbfNODE_EXPORTER_TARGETS: off", False),
        # The last line that names it counts.
        (b"NODE_EXPORTER_TARGETS: off\nNODE_EXPORTER_TARGETS=on", True),
        (b"NODE_EXPORTER_TARGETS=on\nNODE_EXPORTER_TARGETS=off", False),
        # Two files written by PowerShell, put end to end.
        (b"A=1\n\xef\xbb\xbfNODE_EXPORTER_TARGETS=off", False),
        (b"A=1\n\xef\xbb\xbfNODE_EXPORTER_TARGETS=on", True),
        (b"A=1\n\xef\xbb\xbfNODE_EXPORTER_TARGETS: off", False),
        (b"A=1\n\xef\xbb\xbfexport NODE_EXPORTER_TARGETS=off", False),
        (b"A=1\n\xef\xbb\xbf NODE_EXPORTER_TARGETS=off", False),
        (b"\xef\xbb\xbf\xef\xbb\xbfNODE_EXPORTER_TARGETS=off", False),
        # One of the two spellings refuses, wherever it is.
        (b"NODE_EXPORTER_TARGETS=on\n\xef\xbb\xbfNODE_EXPORTER_TARGETS=off", False),
        (b"NODE_EXPORTER_TARGETS=off\n\xef\xbb\xbfNODE_EXPORTER_TARGETS=on", False),
        # A value taken from another name, as python-dotenv does.
        (b"A=off\nNODE_EXPORTER_TARGETS=${A}", False),
    ],
)
@pytest.mark.parametrize("already", [None, "on", "off"])
def test_the_local_switch_as_the_env_file_gives_it(
    monkeypatch, tmp_path, line, on, already
):
    """What the process's environment says comes first."""
    environment = {} if already is None else {"NODE_EXPORTER_TARGETS": already}
    monkeypatch.setattr(os, "environ", environment)
    (tmp_path / ".env").write_bytes(line + b"\n")
    load_env_file(str(tmp_path / ".env"))
    assert node_exporters.allowed() is (on if already is None else already == "on")


@pytest.mark.parametrize("mark", [b"", b"\xef\xbb\xbf"])
@pytest.mark.parametrize(
    "text, on",
    [
        ("UPPER=off", False),
        ("lower=off", False),
        ("lower=on", True),
        ("UPPER=off\nlower=on\nUPPER=off", False),
        ("UPPER=off\nlower=on", False),
        ("lower=on\nUPPER=off", False),
        ("UPPER: off\nlower=on", False),
        ("UPPER=on\nlower=yes", True),
    ],
)
def test_the_local_switch_on_windows_which_reads_a_name_in_any_case(
    monkeypatch, tmp_path, mark, text, on
):
    monkeypatch.setattr(server_address, "is_windows", lambda: True)
    monkeypatch.setattr(os, "environ", {})
    text = text.replace("UPPER", "NODE_EXPORTER_TARGETS")
    text = text.replace("lower", "node_exporter_targets")
    (tmp_path / ".env").write_bytes(mark + b"LOG_LEVEL=info\n" + text.encode())
    load_env_file(str(tmp_path / ".env"))
    assert node_exporters.allowed() is on


@pytest.mark.parametrize(
    "environment, on",
    [
        ({}, True),
        ({"\ufeffNODE_EXPORTER_TARGETS": "off"}, False),
        ({"\ufeffNODE_EXPORTER_TARGETS": "on"}, True),
        # The same bytes where the locale is not UTF-8.
        pytest.param(
            {"\udcef\udcbb\udcbfNODE_EXPORTER_TARGETS": "off"},
            False,
            marks=pytest.mark.skipif(sys.platform == "win32", reason="POSIX names"),
        ),
        ({"\ufeffNODE_EXPORTER_TARGETS": "off", "NODE_EXPORTER_TARGETS": "on"}, True),
    ],
)
def test_the_local_switch_behind_a_mark_in_the_environment(
    monkeypatch, environment, on
):
    monkeypatch.setattr(os, "environ", environment)
    assert node_exporters.allowed() is on


def test_forgotten_targets_leave_nothing(exporters, answers):
    exporters.begin([entry("a"), entry("b", host="10.0.0.2")], ["node_load1"], 0.0, 60)
    idle(exporters._live)
    # Read, and not sent yet: the target is gone from the list by then.
    exporters.begin([entry("b", host="10.0.0.2")], ["node_load1"], 1.0, 60)
    assert [one["id"] for one in results(exporters)] == ["b"]
    exporters.begin([entry("b", version="2")], ["node_load1"], 2.0, 60)
    idle(exporters._live)
    test = entry("t", once=True)
    exporters.begin([entry("b", version="2"), test], ["node_load1"], 3.0, 60)
    exporters.forget()
    assert results(exporters) == []
    assert (exporters._states, exporters._held, exporters._waiting) == ({}, {}, [])
    # Nor the lanes, which hold the credentials.
    assert not exporters._live._slots and not exporters._silent._slots
    assert not exporters._test._slots


def test_a_read_of_the_settings_before_never_leaves(exporters, answers):
    exporters.begin([entry()], ["node_load1"], 0.0, 60)
    idle(exporters._live)
    sent = turn(exporters, [entry(version="2")], 1.0)
    assert [one["version"] for one in sent] == ["2"]


# --- `before` ----------------------------------------------------------------


def sample(value, boot=None, **more):
    """A good read, its CPU at `value`."""
    samples = {"node_load1": {"labels": [], "rows": [(1,)]}, **more}
    if value is not None:
        rows = [("0", "user", value)]
        samples["node_cpu_seconds_total"] = {"labels": ["cpu", "mode"], "rows": rows}
    if boot is not None:
        samples["node_boot_time_seconds"] = {"labels": [], "rows": [(boot,)]}
    return Answer("scraped", samples=samples)


def cpu(one):
    """The CPU of the read before, None without."""
    if "before" not in one:
        assert "before_age_ms" not in one
        return None
    assert one["before_age_ms"] >= 0
    return one["before"]["node_cpu_seconds_total"]["rows"][0][-1]


@pytest.mark.parametrize(
    "reads, expected",
    [
        ([(1, 100), (2, 100), (3, 101)], [None, 1, 2]),
        # Started again, then two reads of that boot.
        ([(9, 100), (1, 500), (2, 500)], [None, None, 1]),
        # A read without the CPU, or whose boot cannot be told.
        ([(1, 100), (None, 100), (3, 100), (4, 100)], [None, None, None, 3]),
        ([(1, 100), (2, None), (3, 100)], [None, None, None]),
        ([(1, None), (2, None)], [None, 1]),
    ],
)
def test_the_cpu_of_the_read_before(exporters, answers, reads, expected):
    found = []
    for at, (value, boot) in enumerate(reads):
        answers["10.0.0.1"] = sample(value, boot)
        (one,) = turn(exporters, [entry()], 60.0 * at)
        found.append(cpu(one))
    assert found == expected


def test_a_failure_keeps_it_and_a_new_version_drops_it(exporters, answers):
    def one_turn(tick, answer, **changes):
        answers["10.0.0.1"] = answer
        (one,) = turn(exporters, [entry(**changes)], tick)
        return one

    one_turn(0.0, sample(1))
    assert "before" not in one_turn(60.0, SILENT)
    assert cpu(one_turn(120.0, sample(2))) == 1
    assert cpu(one_turn(180.0, sample(3), version="2")) is None
    assert cpu(one_turn(240.0, sample(4), version="2")) == 3


def test_the_boot_time_may_move_a_little(exporters, answers):
    """The clock was set, or the machine started again."""
    found = []
    for at, boot in enumerate((100, 110, 121, 90)):
        answers["10.0.0.1"] = sample(at, boot)
        found.append(cpu(turn(exporters, [entry()], 60.0 * at)[0]))
    assert found == [None, 0, None, None]


def test_the_age_of_the_read_before(exporters, answers):
    answers["10.0.0.1"] = sample(1)
    turn(exporters, [entry()], 0.0)
    time.sleep(0.2)
    (one,) = turn(exporters, [entry()], 60.0)
    assert 200 <= one["before_age_ms"] < 5000


def test_only_families_this_read_has(exporters, answers):
    guest = {"node_cpu_guest_seconds_total": {"labels": [], "rows": [(5,)]}}
    answers["10.0.0.1"] = sample(1, **guest)
    turn(exporters, [entry()], 0.0)
    answers["10.0.0.1"] = sample(2)
    (one,) = turn(exporters, [entry()], 60.0)
    assert list(one["before"]) == ["node_cpu_seconds_total"]


# --- Whose turn --------------------------------------------------------------


def test_a_target_is_read_at_its_interval(exporters, answers):
    entries = [entry("a"), entry("b", host="10.0.0.2", interval=3600)]
    for tick in range(0, 601, 60):
        turn(exporters, entries, float(tick))
    assert answers["read"].count("10.0.0.1") == 11
    # Never longer than 5 minutes.
    assert answers["read"].count("10.0.0.2") == 3


def test_a_test_is_read_once_per_version(exporters, answers):
    test = entry("t", host="10.0.0.5", once=True, interval="whatever")
    assert told(turn(exporters, [test], 0.0)) == [("t", "scraped", None)]
    assert turn(exporters, [test], 5.0) == []
    assert turn(exporters, [test], 4000.0) == []
    (again,) = turn(exporters, [{**test, "version": "2"}], 4005.0)
    assert again["version"] == "2" and "before" not in again
    refused = entry("r", once=True, port=0)
    assert told(turn(exporters, [refused], 4010.0)) == [
        ("r", "not_scraped", "invalid_target")
    ]
    assert turn(exporters, [refused], 5000.0) == []


def test_the_tick_waits_for_the_live_lane_alone(exporters, answers, monkeypatch):
    held = threading.Event()
    answers["10.0.0.5"] = lambda: held.wait(SOON) and GOOD
    now = time.monotonic()
    exporters.begin(
        [entry(), entry("t", host="10.0.0.5", once=True)], ["node_load1"], now, 60
    )
    sent = exporters.results(now, 60, lambda: False)
    assert [one["id"] for one in sent] == ["a"]
    assert time.monotonic() - now < 2
    # A live one is waited for, half the interval at most.
    exporters.begin([entry("s", host="10.0.0.5")], ["node_load1"], now, 60)
    now = time.monotonic()
    assert exporters.results(now, 0.4, lambda: False) == []
    assert 0.2 <= time.monotonic() - now < 2
    assert exporters.results(time.monotonic(), 60, lambda: True) == []
    held.set()
    assert [one["id"] for one in results(exporters)] == ["s"]


def test_the_wait_is_ten_seconds_at_most_whatever_the_interval(exporters):
    """Beyond, the tick would run into the systemd watchdog."""
    lanes = MagicMock()
    lanes.live.finished.return_value = []
    lanes.silent.finished.return_value = []
    lanes.test.finished.return_value = []
    exporters._live, exporters._silent = lanes.live, lanes.silent
    exporters._test = lanes.test
    exporters.results(100.0, 3600, lambda: False)
    assert lanes.live.finished.call_args.args[0] == 110.0
    lanes.silent.finished.assert_called_once_with(0)
    lanes.test.finished.assert_called_once_with(0)


class World:
    """The three lanes with a clock of their own: a read of `host` lasts what
    `lasts` says, on as many threads as the real lane has."""

    def __init__(self, exporters, lasts):
        self.now = 0.0
        self.lasts = lasts
        # (tick, id) of each turn, and (end, id, error) of each read.
        self.turns = []
        self.ended = []
        self.most_silent = 0
        for name in ("_live", "_silent", "_test"):
            lane = getattr(exporters, name)
            setattr(exporters, name, Lane(self, lane._runs.size, lane._lookups.size))
        self.exporters = exporters

    def run(self, entries, until, every=60, queued=0):
        """Ticks every `every` seconds, `queued` bytes of payloads waiting."""
        while self.now < until:
            tick = self.now
            self.exporters.begin(entries, ["node_load1"], tick, every)
            self.now = tick + min(10, every / 2)
            for one in self.exporters.results(tick, every, lambda: False, queued):
                self.ended.append((tick + one["offset_ms"] / 1000, one))
            self.now = tick + every

    def gaps(self, name):
        ticks = [tick for tick, one in self.turns if one == name]
        return [after - before for before, after in itertools.pairwise(ticks)]


class Lane:
    def __init__(self, world, runs, lookups):
        self.world = world
        self.free = {False: [0.0] * runs, True: [0.0] * lookups}
        # id -> [version, last turn, end of its read]
        self.slots = {}
        self.finished_later = []

    def begin(self, checks, tick):
        slots = {}
        for check in checks:
            slot = self.slots.get(check.id)
            if slot is None or slot[0] != check.version:
                slot = [check.version, None, 0.0]
            slots[check.id] = slot
            if slot[1] is not None and tick - slot[1] < check.interval:
                continue
            slot[1] = tick
            self.world.turns.append((tick, check.id))
            if slot[2] > tick:
                self.tell(check, tick, tick, None, check_scheduler.OVER_BUDGET)
                continue
            lasts = self.world.lasts(check.id, tick)
            by_name = lasts == "name"
            held, lasted = (20, 5) if by_name else (abs(lasts), abs(lasts))
            start = max(tick, heapq.heappop(self.free[by_name]))
            heapq.heappush(self.free[by_name], start + held)
            slot[2] = start + lasted
            good = by_name or lasts >= 0
            answer = self.good(check.id, tick) if good else SILENT
            error = check_scheduler.DNS_FAILED if by_name else None
            self.tell(check, start, slot[2], answer, error)
        self.slots = slots

    def good(self, _name, _tick):
        return GOOD

    def tell(self, check, start, end, result, error):
        self.finished_later.append(
            Finished(check, str(uuid.uuid4()), start, end, result, error)
        )

    def finished(self, until, _stopped=None):
        now = self.world.now
        ended = [one for one in self.finished_later if one.ended <= now]
        self.finished_later = [one for one in self.finished_later if one.ended > now]
        return ended

    def forget(self):
        pass


def heaviest(world):
    """What one of its reads weighs in a payload."""
    return max(len(json.dumps(one)) for _ended, one in world.ended)


def many(count, prefix="t"):
    return [entry(f"{prefix}{n}") for n in range(count)]


def test_silent_targets_leave_the_live_ones_alone(exporters):
    """100 silent among 300: once they are known, every live one is read at
    its interval, and its read ends within the second."""
    world = World(exporters, lambda name, _now: -10 if int(name[1:]) % 3 == 0 else 0.05)
    world.run(many(300), 3600)
    live = [f"t{n}" for n in range(300) if n % 3]
    assert {gap for name in live for gap in world.gaps(name)} == {60}
    late = [
        one
        for ended, one in world.ended
        if one["outcome"] == "scraped" and ended > 180 and ended % 60 > 1.5
    ]
    assert late == []
    # Nothing is said of a turn put off, nor of one still under way.
    after = {one.get("error") for ended, one in world.ended if ended > 180}
    assert after == {None, "timeout"}


@pytest.mark.parametrize("count, lasts", [(1, -10), (60, -10), (20, "name")])
def test_the_fourth_failure_comes_no_later(exporters, count, lasts):
    """What the lane has the time to read is read at every interval."""
    world = World(exporters, lambda _name, _now: lasts)
    world.run(many(count), 1200)
    for name in (f"t{n}" for n in range(count)):
        assert set(world.gaps(name)) == {60}
        fourth = [ended for ended, one in world.ended if one["id"] == name][3]
        assert fourth < 240


def test_a_target_that_falls_again_is_read_at_each_interval(exporters):
    """In a lane that has no room: its good reads have it start again from
    the first failure, and the server pages at the fourth."""

    def lasts(name, now):
        return 0.05 if name == "t0" and 1800 <= now < 3000 else -10

    world = World(exporters, lasts)
    world.run(many(300), 3400)
    ticks = [tick for tick, name in world.turns if name == "t0" and tick >= 3000]
    assert ticks[:4] == [3000, 3060, 3120, 3180]


@pytest.mark.parametrize("count, lasts, since", [(300, -10, 0), (300, "name", 900)])
def test_three_hundred_silent_targets_are_all_read_in_time(
    exporters, count, lasts, since
):
    """Each at least every 5 minutes. Names behind a dead resolver hold their
    threads for twice as long: the burst of their first failures takes some
    minutes more."""
    world = World(exporters, lambda _name, _now: lasts)
    world.run(many(count), 4500)
    ends = {}
    for ended, one in world.ended:
        if one["outcome"] == "failed":
            ends.setdefault(one["id"], []).append(ended)
    assert len(ends) == count
    worst = max(
        after - before
        for times in ends.values()
        for before, after in itertools.pairwise(sorted(times))
        if before >= since
    )
    assert worst <= node_exporters.MAX_WAIT


def test_a_target_that_answers_again_is_live_again(exporters):
    world = World(exporters, lambda _name, now: -10 if now < 600 else 0.05)
    world.run(many(1), 600)
    assert exporters._states["t0"].silent is True
    assert list(exporters._silent.slots) == ["t0"]
    world.run(many(1), 1200)
    assert exporters._states["t0"].silent is False
    assert list(exporters._live.slots) == ["t0"]
    # A turn at each interval all along: the moves cost none, and add none.
    assert set(world.gaps("t0")) == {60}


def test_a_quick_failure_stays_with_the_live_ones(exporters):
    world = World(exporters, lambda _name, _now: -0.01)
    world.run(many(1), 1200)
    assert exporters._states["t0"].silent is False
    assert set(world.gaps("t0")) == {60}


def test_quick_failures_before_the_silence_do_not_cost_a_turn(exporters):
    """Known for down already when it falls silent, in a lane with no room
    left: the lane reads it as it joins, and that turn is counted."""

    def lasts(name, now):
        return -0.01 if name == "t0" and now < 1200 else -30

    world = World(exporters, lasts)
    world.run(many(200), 1321)
    ticks = [tick for tick, name in world.turns if name == "t0"]
    assert ticks == [60.0 * n for n in range(23)]
    state = exporters._states["t0"]
    assert state.silent and state.last_turn == 1320


def test_a_read_that_outlives_its_interval(exporters):
    """Over budget while live, and its lane is settled once it ended."""
    world = World(exporters, lambda _name, _now: -90)
    world.run(many(1), 1800)
    errors = [one["error"] for _ended, one in world.ended]
    assert errors[:3] == ["over_budget", "timeout", "over_budget"]
    assert set(errors[4:]) == {"timeout"}


def test_a_silent_target_that_is_refused(exporters, monkeypatch):
    world = World(exporters, lambda _name, _now: -10)
    world.run(many(1), 300)
    assert exporters._states["t0"].silent is True
    for lane in ("_live", "_silent", "_test"):
        setattr(exporters, lane, CheckScheduler())
    monkeypatch.setenv("NODE_EXPORTER_TARGETS", "off")
    assert told(turn(exporters, many(1), 301.0)) == [
        ("t0", "not_scraped", "switched_off")
    ]
    assert exporters._states["t0"].silent is False


def test_a_refusal_within_the_interval_forgets_the_read_under_way(
    exporters, monkeypatch
):
    """Its read is dropped and never counted: one more turn on its account
    would keep a target from the silent lane for good."""
    world = World(exporters, lambda _name, _now: -90)
    world.run(many(1), 1)
    assert exporters._states["t0"].under_way == 1
    monkeypatch.setenv("NODE_EXPORTER_TARGETS", "off")
    exporters.begin(many(1), ["node_load1"], 30.0, 60)
    assert exporters._states["t0"].under_way == 0


# --- What leaves -------------------------------------------------------------


def test_the_offset_counts_from_the_tick_that_carries_it(exporters, answers):
    now = time.monotonic()
    exporters.begin([entry()], ["node_load1"], now, 60)
    idle(exporters._live)
    (one,) = exporters.results(now + 60, 60, lambda: False)
    assert -60_000 <= one["offset_ms"] <= -50_000
    assert one["duration_ms"] >= 0
    assert exporters.results(now + 60, 60, lambda: True) == []


def test_a_payload_has_a_budget_and_a_late_read_waits_whole(
    exporters, answers, monkeypatch
):
    monkeypatch.setattr(node_exporters, "MAX_BLOCK_BYTES", 1000)
    entries = [entry(name, host=f"10.0.0.{n}") for n, name in enumerate("abcde", 1)]
    seen = []
    exporters.begin(entries, ["node_load1"], 0.0, 60)
    idle(exporters._live)
    for _ in range(5):
        sent = results(exporters)
        assert len(json.dumps(sent)) <= 1000
        seen += [one["id"] for one in sent]
    assert sorted(seen) == list("abcde")
    assert exporters._waiting == []


def test_no_target_is_starved_by_an_overload(exporters, monkeypatch, capsys):
    """300 large servers, whose reads always end in the same order, and room
    for half of them in a payload."""
    world = World(exporters, lambda name, _now: 0.05 + int(name[1:]) / 1000)
    world.run(many(300), 60)
    monkeypatch.setattr(node_exporters, "MAX_BLOCK_BYTES", 148 * (heaviest(world) + 64))
    world.run(many(300), 3600)
    ticks = {}
    for ended, one in world.ended:
        ticks.setdefault(one["id"], []).append(ended)
    assert len(ticks) == 300
    for ended in ticks.values():
        # Its own reads in the order they ended, and news every third tick.
        assert ended == sorted(ended)
        assert max(after - before for before, after in itertools.pairwise(ended)) <= 180
        assert ended[-1] >= 3600 - 5 * 60
    said = capsys.readouterr().out
    assert said.count("do not all fit in a payload") == 1
    monkeypatch.undo()
    world.run(many(300), 3720)
    assert exporters._waiting == []
    assert capsys.readouterr().out.count("all fit in a payload again") == 1


def test_one_read_of_each_before_a_second(exporters, monkeypatch):
    """However many of its reads wait, a target takes one place at a time."""
    world = World(exporters, lambda name, _now: 0.05 + int(name[1:]) / 1000)
    monkeypatch.setattr(node_exporters, "MAX_BLOCK_BYTES", 0)
    world.run(many(4), 180)
    one_read = max(one.weight for one in exporters._waiting)

    def served(tick, room):
        monkeypatch.setattr(node_exporters, "MAX_BLOCK_BYTES", room * one_read)
        return [one["id"] for one in exporters.results(tick, 60, lambda: False)]

    # Each was served at a tick of its own, and two reads of each still wait.
    assert [served(180.0 + n, 1) for n in range(4)] == [["t0"], ["t1"], ["t2"], ["t3"]]
    assert served(240.0, 6) == ["t0", "t1", "t2", "t3", "t0", "t1"]


def test_a_full_payload_now_and_then_is_not_said(exporters, monkeypatch, capsys):
    world = World(exporters, lambda _name, _now: 0.05)
    for _ in range(4):
        monkeypatch.setattr(node_exporters, "MAX_BLOCK_BYTES", 0)
        world.run(many(3), world.now + 60 * (node_exporters.CROWDED_AFTER - 1))
        monkeypatch.undo()
        world.run(many(3), world.now + 60)
    assert "fit in a payload" not in capsys.readouterr().out


def test_three_reads_of_a_target_wait_at_most(exporters, answers, monkeypatch):
    monkeypatch.setattr(node_exporters, "MAX_BLOCK_BYTES", 0)
    for value in range(5):
        answers["10.0.0.1"] = sample(value)
        assert turn(exporters, [entry()], 60.0 * value) == []
    monkeypatch.undo()
    sent = results(exporters)
    values = [one["samples"]["node_cpu_seconds_total"]["rows"][0][-1] for one in sent]
    assert values == [2, 3, 4]
    # Each with the read before it, sent or not.
    assert [cpu(one) for one in sent] == [1, 2, 3]


def test_an_outage_of_two_hours(exporters, capsys):
    """The queue is full of heavy payloads: the reads wait, a test's answer
    too, and leave with the first payload that has room."""
    world = World(exporters, lambda _name, _now: 0.05)
    world.run(many(20), 600)
    before = len(world.ended)
    heavy = node_exporters.QUEUE_STOP + 1
    test = entry("test", once=True)
    world.run([*many(20), test], 7200, queued=heavy)
    # Under the first edge, over the second: still not.
    world.run([*many(20), test], 7800, queued=node_exporters.QUEUE_RESUME + 1)
    assert len(world.ended) == before
    assert all(isinstance(one.entry, bytes) for one in exporters._waiting)
    # Nothing else holds the samples, or compressing them would free nothing.
    assert all(one.finished.result is None for one in exporters._waiting)
    # Back, in one tick.
    world.run([*many(20), test], 7860, queued=node_exporters.QUEUE_RESUME)
    back = world.ended[before:]
    assert [one["id"] for _ended, one in back].count("test") == 1
    assert back[0][1]["id"] == "test"
    # Counted from the tick of the payload that carries it.
    assert back[0][1]["offset_ms"] == round((600.05 - 7800) * 1000)
    for name in (f"t{n}" for n in range(20)):
        ended = [round(at, 2) for at, one in back if one["id"] == name]
        assert ended == [7680.05, 7740.05, 7800.05]
    said = capsys.readouterr().out
    assert said.count("reads are kept here") == 1
    assert said.count("reads are sent again") == 1
    # They wait for the queue, not for room in a payload.
    assert "fit in a payload" not in said
    # And the first edge is the higher one again.
    world.run(many(20), 7920, queued=node_exporters.QUEUE_STOP)
    assert len(world.ended) == before + len(back) + 20


def junk(size, seed):
    """Labels that compress as badly as labels can."""
    return "".join(random.Random(seed).choices(string.ascii_letters, k=size))


def disks(size, seed):
    rows = [(junk(size, seed), 1)]
    family = {"labels": ["mountpoint"], "rows": rows}
    return Answer("scraped", samples={"node_filesystem_size_bytes": family})


def waiting(exporters):
    """The minutes of the reads that wait, per target."""
    found = {}
    for one in sorted(exporters._waiting, key=lambda one: one.finished.ended):
        minute = int(one.finished.ended // 60)
        found.setdefault(one.finished.check.id, []).append(minute)
    return found


def bytes_waiting(exporters):
    return sum(len(one.entry) for one in exporters._waiting)


HEAVY = node_exporters.QUEUE_STOP + 1


def test_the_reads_that_wait_have_a_budget(exporters, monkeypatch, capsys):
    """An outage of two hours, and servers whose pages are heavy."""
    sizes = {f"t{n}": 3000 if n % 3 else 6000 for n in range(90)}
    pages = {name: disks(size, name) for name, size in sizes.items()}
    monkeypatch.setattr(Lane, "good", lambda _self, name, _tick: pages[name])
    world = World(exporters, lambda name, _now: 0.05 + int(name[1:]) / 1000)
    world.run(many(90), 60)
    # Room for a read of each and some more.
    monkeypatch.setattr(node_exporters, "MAX_WAITING_BYTES", 360_000)
    monkeypatch.setattr(node_exporters, "WAITING_RESUME", 270_000)
    while world.now < 7200:
        world.run(many(90), world.now + 60, queued=HEAVY)
        assert bytes_waiting(exporters) <= 360_000
    assert bytes_waiting(exporters) > 355_000
    kept = waiting(exporters)
    # The last read of each, before a second one of any.
    assert len(kept) == 90
    assert all(minutes[-1] == 119 for minutes in kept.values())
    # Those that weigh the most gave theirs up first.
    counts = {
        size: {len(kept[name]) for name in kept if sizes[name] == size}
        for size in (3000, 6000)
    }
    assert max(counts[6000]) == 1 and max(counts[3000]) == 2
    said = capsys.readouterr().out
    assert said.count("the oldest are dropped") == 1
    assert "no longer dropped" not in said
    # And back.
    monkeypatch.setattr(node_exporters, "MAX_BLOCK_BYTES", 1 << 30)
    world.run(many(90), 7260)
    assert exporters._waiting == []
    assert capsys.readouterr().out.count("no longer dropped") == 1


def test_what_is_dropped_when_one_read_of_each_is_too_much(exporters, monkeypatch):
    """The oldest read, whoever it is of: a test that ended long ago too."""
    monkeypatch.setattr(Lane, "good", lambda _self, name, _tick: disks(3000, name))
    # t0 ends first, and last every other minute.
    world = World(
        exporters, lambda name, now: 0.05 + abs(now % 120 // 6 - int(name[1:])) / 1000
    )
    entries = [*many(4), entry("x9", once=True)]
    world.run(entries, 60, queued=HEAVY)
    # Half a read of slack: with its random run, one weighs a few bytes more.
    one = max(len(one.entry) for one in exporters._waiting)
    monkeypatch.setattr(node_exporters, "MAX_WAITING_BYTES", 5 * one + one // 2)
    world.run(entries, 180, queued=HEAVY)
    assert waiting(exporters) == {"t0": [2], "t1": [2], "t2": [2], "t3": [2], "x9": [0]}
    monkeypatch.setattr(node_exporters, "MAX_WAITING_BYTES", 3 * one + one // 2)
    world.run(entries, 240, queued=HEAVY)
    assert waiting(exporters) == {"t0": [3], "t1": [3], "t2": [3]}


def test_no_ordinary_read_is_dropped(exporters, monkeypatch, capsys):
    """300 servers of some 2,000 samples and 64 cores, for two hours."""
    chance = random.Random(1).random
    rows = [
        (f"/dev/mapper/vg-lv{n}", "ext4", f"/srv/data{n}", 1e12 * chance())
        for n in range(1500)
    ]
    cores = [(str(n // 8), "idle", 1e6 * chance()) for n in range(512)]
    samples = {
        "node_filesystem_size_bytes": {
            "labels": ["device", "fstype", "mountpoint"],
            "rows": rows,
        },
        "node_cpu_seconds_total": {"labels": ["cpu", "mode"], "rows": cores},
    }
    answer = Answer("scraped", samples=samples)
    monkeypatch.setattr(Lane, "good", lambda _self, _name, _tick: answer)
    world = World(exporters, lambda _name, _now: 0.05)
    # A tenth of them, for a tenth of the budget: the test is a quick one.
    monkeypatch.setattr(
        node_exporters, "MAX_WAITING_BYTES", node_exporters.MAX_WAITING_BYTES // 10
    )
    world.run(many(30), 600, queued=HEAVY)
    assert waiting(exporters) == {f"t{n}": [7, 8, 9] for n in range(30)}
    assert "dropped" not in capsys.readouterr().out


def test_the_cpu_kept_between_two_reads_is_bounded(exporters, answers):
    """1,024 threads are remembered. Labels that no machine has are not: the
    next read says nothing of that one."""
    chance = random.Random(1).random
    modes = "idle iowait irq nice softirq steal system user".split()

    def cores(count):
        rows = [
            (str(n), mode, 1e9 * round(chance(), 11))
            for n in range(count)
            for mode in modes
        ]
        family = {"labels": ["cpu", "mode"], "rows": rows}
        return Answer("scraped", samples={"node_cpu_seconds_total": family})

    odd = Answer(
        "scraped",
        samples={
            "node_cpu_seconds_total": {
                "labels": ["cpu"],
                "rows": [(junk(200, n), 1) for n in range(5000)],
            }
        },
    )
    said = []
    for at, page in enumerate((cores(1024), cores(1024), odd, cores(4), cores(4))):
        answers["10.0.0.1"] = page
        (one,) = turn(exporters, [entry()], 60.0 * at)
        said.append(len(cpu_rows(one)))
    assert said == [0, 8192, 8192, 0, 32]


def cpu_rows(one):
    return one.get("before", {}).get("node_cpu_seconds_total", {}).get("rows", [])


def test_the_largest_read_fits_in_a_payload():
    """What no page can pass, else it would wait for ever and hold back every
    read after it."""
    lines = [
        b'node_cpu_seconds_total{cpu="%d%s"} 1.2345678901234567e-300\n'
        % (n, b"x" * 180)
        for n in range(10_000)
    ]
    answer = node_exporter_read.parse(lines, node_exporters.CPU_FAMILIES)
    assert answer.samples and not answer.truncated
    twice = json.dumps([answer.samples, answer.samples])
    assert len(twice) < node_exporters.MAX_BLOCK_BYTES / 2


def test_a_defect_of_ours_quotes_nothing(exporters, monkeypatch):
    def broken(*_args):
        raise KeyError("hunter2")

    monkeypatch.setattr(exporters, "_read", broken)
    monkeypatch.setattr(exporters, "_take", broken)
    for call in (
        lambda: exporters.begin([entry()], [], 0.0, 60),
        lambda: exporters.results(0.0, 60, lambda: False),
    ):
        with pytest.raises(RuntimeError, match="^KeyError$"):
            call()


# --- The agent ---------------------------------------------------------------


@pytest.fixture
def agent(exporters):
    one = Agent.__new__(Agent)
    one._telemetry = {}
    one.node_exporters = exporters
    one.queue = SynchronizationQueue(10)
    one.config = {
        "interval": 60,
        "node_exporter_families": ["node_load1"],
        "node_exporter_targets": [entry()],
    }
    return one


def tick(agent):
    data = {}
    started = time.monotonic()
    agent._begin_node_exporters(data, started)
    agent._finish_node_exporters(data, started)
    return data


def test_the_block_exists_while_the_config_names_a_target(agent, answers):
    (one,) = tick(agent)["node_exporters"]
    assert one["outcome"] == "scraped"
    assert tick(agent) == {"node_exporters": []}
    for nobody in ([], None, {"a": 1}, "all"):
        agent.config["node_exporter_targets"] = nobody
        assert tick(agent) == {}
        assert agent.node_exporters._held == {}
    agent.node_exporters = None
    assert tick(agent) == {}


def test_a_heavy_queue_takes_no_read(agent, answers, monkeypatch):
    agent.queue.put(QueuedPayload(b"x" * 100, 0.0))
    monkeypatch.setattr(node_exporters, "QUEUE_STOP", 99)
    monkeypatch.setattr(node_exporters, "QUEUE_RESUME", 50)
    assert tick(agent) == {"node_exporters": []}
    agent.queue.get()
    (one,) = tick(agent)["node_exporters"]
    assert one["outcome"] == "scraped"


@pytest.mark.parametrize("half", ["begin", "results"])
def test_the_block_is_null_when_either_half_fails(agent, answers, half):
    with patch.object(agent.node_exporters, half, side_effect=RuntimeError("Bug")):
        assert tick(agent) == {"node_exporters": None}


def test_nothing_of_a_target_is_logged_or_sent_in_telemetry(agent, monkeypatch, capsys):
    monkeypatch.setenv("LOG_LEVEL", "debug")

    def resolve(name):
        raise OSError(24, f"no file for {name}")

    monkeypatch.setattr(check_scheduler, "resolve", resolve)
    secret = {
        "scheme": "https",
        "basic_auth": {"username": "tok-abc", "password": "hunter2"},
        "timeout": 1,
    }
    header = {"header": {"name": "X-Secret", "value": "hunter2"}}
    agent.config["node_exporter_targets"] = [
        entry("a", host="secret-host", **secret),
        entry("b", host="10.9.8.7", port=0, **header),
        entry("c", host="10.9.8.7", **header),
    ]
    data = tick(agent)
    assert {one["outcome"] for one in data["node_exporters"]} == {"not_scraped"}
    assert len(data["node_exporters"]) == 3
    everything = capsys.readouterr().out + json.dumps([data, agent._telemetry])
    assert "node_exporters" in everything
    assert not [word for word in SECRETS if word in everything]


def test_the_reads_frame_the_tick():
    """Begun before the collectors, taken after the last synchronous POST, and
    in the payload that is queued."""
    agent = make_agent({"enabled": True, "interval": 90})
    agent.config["node_exporter_targets"] = [entry()]
    agent.config["node_exporter_families"] = ["node_load1"]
    agent.queue.weight.return_value = 7
    steps = MagicMock()
    steps.exporters.begin.return_value = None
    steps.exporters.results.return_value = [{"id": "a"}]
    agent.node_exporters = steps.exporters
    with patch.multiple(
        agent,
        _collect_metrics=steps.collect,
        _packages_sync_with_telemetry=steps.packages,
        _systemd_inventory_sync_with_telemetry=steps.inventory,
    ), patch.object(agent_module, "dry_run", return_value=False), patch.object(
        agent_module, "updater_status", return_value=None
    ):
        run_one_tick(agent)
    assert [name for name, _args, _kwargs in steps.mock_calls] == [
        "exporters.begin",
        "collect",
        "packages",
        "inventory",
        "exporters.results",
    ]
    started = steps.collect.call_args.args[1]
    steps.exporters.begin.assert_called_once_with(
        [entry()], ["node_load1"], started, 90
    )
    steps.exporters.results.assert_called_once_with(
        started, 90, agent_module.exit_event.is_set, 7
    )
    queued = json.loads(gzip.decompress(agent.queue.put.call_args_list[0].args[0].body))
    assert queued["node_exporters"] == [{"id": "a"}]
    assert "node_exporters_begin" in queued["_telemetry"]


def test_a_host_switched_off_forgets_its_targets():
    agent = Agent.__new__(Agent)
    agent.synchronizer = MagicMock()
    agent.synchronizer.get_config.return_value = {"enabled": None}
    agent.queue = MagicMock()
    agent.node_exporters = MagicMock()
    agent.apt_state_worker = agent.update_request = None
    exit_event = MagicMock()
    # Stopped while it waits for the next pass.
    exit_event.is_set.side_effect = lambda: exit_event.wait.called
    with patch.object(agent, "_handle_sighup_refresh"), patch.object(
        agent, "_apply_config_driven_refresh"
    ), patch.object(agent, "_cleanup"), patch.object(
        agent_module, "exit_event", exit_event
    ):
        agent.run()
    agent.node_exporters.forget.assert_called_once_with()
