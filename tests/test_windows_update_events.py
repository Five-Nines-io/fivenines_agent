"""What Windows installed (fivenines_agent/windows_update_events.py): the read
of the System log's entries 19 and 20, its cursor, and the worker that sends
them.

`Log` stands for the log: it answers the queries the reader writes, over
entries rendered as Windows renders them. No failed entry (20) has been
recorded on a real Windows yet: its fields' names are the provider's own, and
the Windows job checks them there.

The contract file's keys come from ticks it does not carry, so these tests
give each entry ticks of their own and recompute its key from them.
"""

import calendar
import hashlib
import html
import json
import os
import pathlib
import re
import threading
import time
import types
from collections import Counter
from unittest.mock import MagicMock, patch

import pytest

import fivenines_agent.windows_update as wu
import fivenines_agent.windows_update_events as events
from tests.test_windows_update import _inputs
from tests.windows_update_replay import ReplayBackend


CONTRACT_PATH = (
    pathlib.Path(__file__).parent
    / "fixtures/windows_update_history/windows_update_history_contract_payload.json"
)
CONTRACT = json.loads(CONTRACT_PATH.read_text(encoding="ascii"))
SCENARIOS = CONTRACT["scenarios"]
CONFIG = {"windows_update": True, "windows_update_events": True}
STORED = CONTRACT["ack"]["stored"]
GUID = "6d1f0c5e-2b7a-4b1c-9a53-0e4e6f3b7a11"
TITLE = "2026-12 Cumulative Update (KB5143584)"
START = calendar.timegm((2026, 12, 10, 2, 0, 0))
DAY = 86400


def entry_xml(record_id, at, title=TITLE, failed=None, guid=GUID, revision=1, **more):
    """An entry as EvtRender gives it, logged `at` (an epoch), its fraction
    made from its number. `failed`: the error code, of an entry 20. A field
    given as None is left out."""
    fields = {
        "updateTitle": title,
        "updateGuid": guid and "{%s}" % guid.upper(),
        "updateRevisionNumber": revision,
        "serviceGuid": "{9482F4B4-E343-43B6-B170-9A65BC822C77}",
    }
    if failed is not None:
        fields = {"errorCode": failed or None, **fields}
    data = "".join(
        f"<Data Name='{name}'>{html.escape(str(value), quote=False)}</Data>"
        for name, value in fields.items()
        if value is not None
    )
    stamp = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(at))
    return (
        "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>"
        "<System><Provider Name='Microsoft-Windows-WindowsUpdateClient' "
        "Guid='{945a8954-c147-4acd-923f-40c45405a658}'/>"
        f"<EventID>{more.get('event_id', 19 if failed is None else 20)}</EventID>"
        "<Version>1</Version><Level>4</Level><Task>1</Task><Opcode>13</Opcode>"
        "<Keywords>0x8000000000000018</Keywords>"
        f"<TimeCreated SystemTime='{stamp}.{fraction(record_id):07d}Z'/>"
        f"<EventRecordID>{record_id}</EventRecordID><Correlation/>"
        "<Execution ProcessID='1234' ThreadID='5678'/><Channel>System</Channel>"
        "<Computer>SECRET-HOST</Computer><Security UserID='S-1-5-18'/></System>"
        f"<EventData>{data}</EventData></Event>"
    )


def fraction(record_id):
    return record_id * 7919 % 10_000_000


def key_of(record_id, at, event_id=19, update_id=GUID, revision=1):
    """The contract's key, written out apart from the reader's own."""
    ticks = (at + 11644473600) * 10_000_000 + fraction(record_id)
    text = f"{record_id}|{ticks}|{event_id}|{update_id}|{revision}"
    return hashlib.sha256(text.encode()).hexdigest()


class Log(ReplayBackend):
    """The reads the rest of the payload makes, replayed, and a System log."""

    def __init__(self, *entries):
        super().__init__(_inputs())
        self.entries = list(entries)
        self.queries = []
        self.retrieved = 0
        self.error = None
        self.release = None

    def system_log(self, query, newest_first=False):
        self.queries.append(query)
        if self.release is not None:
            self.release.wait(10)
        if self.error is not None:
            raise self.error
        at = re.search(r"EventRecordID>=(\d+)", query)
        since = re.search(r"@SystemTime>='([^']+)'", query)
        for xml in reversed(self.entries) if newest_first else self.entries:
            record = wu.event_record(xml)
            if record is not None:
                if at and record["record_id"] < int(at.group(1)):
                    continue
                if since and (record["time"] or "9") < since.group(1):
                    continue
            self.retrieved += 1
            yield record, xml


@pytest.fixture(autouse=True)
def _reader(monkeypatch):
    wu._stalled_pass = wu._stalled_qfe = None
    monkeypatch.setattr(wu, "available", lambda: True)
    # COM is Windows' own; the pass is the real one.
    monkeypatch.setattr(wu, "_pass", wu.collect)
    yield
    wu._stalled_pass = wu._stalled_qfe = None


@pytest.fixture
def errors(monkeypatch):
    lines = []
    monkeypatch.setattr(
        events, "log", lambda line, level="info": lines.append((level, line))
    )
    return lines


@pytest.fixture
def cursor(tmp_path):
    return tmp_path / events.CURSOR_FILE


def make_worker(monkeypatch, tmp_path, log, send=None):
    monkeypatch.setattr(wu, "config_dir", lambda: str(tmp_path))
    monkeypatch.setattr(wu, "WindowsBackend", lambda: log)
    worker = wu.WindowsUpdateWorker(send or MagicMock(return_value=dict(STORED)))
    worker.update(CONFIG, False)
    return worker


def sent(worker, config=None):
    """What one cycle posts."""
    worker._send.reset_mock()
    worker.cycle(config or CONFIG, False)
    return worker._send.call_args.args[0]


def ids(message):
    return [entry["record_id"] for entry in message["history_events"]]


def many(count, first=1, **more):
    return [entry_xml(n, START + n, **more) for n in range(first, first + count)]


# --- The contract ----------------------------------------------------------------


def test_the_contract_is_the_server_s_byte_for_byte():
    """As committed: a Windows checkout may turn its line endings to CRLF."""
    raw = CONTRACT_PATH.read_bytes().replace(b"\r\n", b"\n")
    assert len(raw) == 6721
    assert hashlib.sha256(raw).hexdigest() == (
        "2bc4d97e1427763f393e1ac18cbc8087ebf4a16fba504485c42167cefef1e910"
    )


def logged(rows):
    """The contract's entries as Windows logs them."""
    return [
        entry_xml(
            row["record_id"],
            epoch(row["time"]),
            row["title"],
            failed=row["hresult"],
            guid=row["update_id"],
            revision=row["revision"],
        )
        for row in rows
    ]


def epoch(text):
    return calendar.timegm(time.strptime(text, "%Y-%m-%dT%H:%M:%SZ"))


def expected(rows):
    """The contract's entries under the keys of this file's ticks."""
    return [
        {
            **row,
            "key": key_of(
                row["record_id"],
                epoch(row["time"]),
                19 if row["result"] == "succeeded" else 20,
                row["update_id"],
                row["revision"],
            ),
        }
        for row in rows
    ]


@pytest.mark.parametrize(
    "name", ["first_read", "undone_at_the_restart", "definitions_failed"]
)
def test_a_scenario_with_entries(name, monkeypatch, tmp_path):
    scenario = SCENARIOS[name]
    log = Log(*logged(scenario["history_events"]))
    worker = make_worker(monkeypatch, tmp_path, log)
    message = sent(worker)
    assert message["history_events"] == expected(scenario["history_events"])
    assert message["truncated"]["history_events"] is scenario["truncated"]
    assert set(message["history_events"][0]) == set(scenario["history_events"][0])
    # What Windows logged since, and that alone.
    then = scenario.get("then", [])
    log.entries += logged(then)
    assert sent(worker)["history_events"] == expected(then)


def test_the_scenarios_without_entries(monkeypatch, tmp_path):
    assert set(SCENARIOS) == {
        "first_read",
        "undone_at_the_restart",
        "definitions_failed",
        "nothing_new",
        "log_unread",
    }
    log = Log()
    worker = make_worker(monkeypatch, tmp_path, log)
    message = sent(worker)
    assert message["history_events"] == SCENARIOS["nothing_new"]["history_events"] == []
    assert message["truncated"]["history_events"] is False
    log.error = OSError(5, "denied")
    message = sent(worker)
    assert message["history_events"] is SCENARIOS["log_unread"]["history_events"]
    assert message["history_events"] is None
    assert message["truncated"]["history_events"] is False


def test_nothing_else_leaves_the_machine(monkeypatch, tmp_path):
    log = Log(entry_xml(1, START), entry_xml(2, START, failed="0x800f0922"))
    text = json.dumps(sent(make_worker(monkeypatch, tmp_path, log))["history_events"])
    for private in ("SECRET-HOST", "S-1-5-18", "9482f4b4", "1234", "5678"):
        assert private.lower() not in text.lower()


# --- Without the key ---------------------------------------------------------------


def test_without_the_key_the_log_is_not_opened(monkeypatch, tmp_path):
    log = Log(entry_xml(1, START))
    worker = make_worker(monkeypatch, tmp_path, log)
    plain = {"windows_update": True}
    worker.update(plain, False)
    message = sent(worker, plain)
    assert message == wu.collect(Log())
    assert "history_events" not in message
    assert "history_events" not in message["truncated"]
    assert log.queries == [] and os.listdir(tmp_path) == []


def test_the_key_counts_only_at_the_top_level_and_beside_windows_update():
    assert wu.events_requested(CONFIG) is True
    assert not wu.events_requested({"windows_update_events": True})
    assert not wu.events_requested({"windows_update": True})
    assert not wu.events_requested({"windows_update": {"windows_update_events": True}})
    assert not wu.events_requested(None)


# --- One entry -----------------------------------------------------------------------


def one(xml):
    found, *_ = events._take([(wu.event_record(xml), xml)])
    assert len(found) == 1
    return found[0]


def test_the_key_is_the_sha256_of_the_record_s_identity():
    # 2026-12-10T02:00:00.238871Z, in 100 ns since 1601.
    text = f"4090|134413416002388710|19|{GUID}|1"
    assert one(entry_xml(4090, START))["key"] == (
        hashlib.sha256(text.encode()).hexdigest()
    )
    assert events.event_key(7, 8, 20, None, None) == (
        hashlib.sha256(b"7|8|20||").hexdigest()
    )


@pytest.mark.parametrize(
    "text, ticks",
    [
        ("1601-01-01T00:00:00Z", 0),
        ("1970-01-01T00:00:00.0000001Z", 116444736000000001),
        ("2026-12-10T02:00:00.9999999Z", 134413416009999999),
        # Older systems write nine digits, the last two always zero.
        ("2026-12-10T02:00:00.999999900Z", 134413416009999999),
        ("2026-12-10T02:00:00.5Z", 134413416005000000),
        ("2026-02-30T02:00:00Z", None),
        ("2026-12-10 02:00:00", None),
        ("2026-12-10T02:00:00Z<", None),
        (None, None),
    ],
)
def test_ticks_are_exact(text, ticks):
    assert events.ticks(text) == ticks


@pytest.mark.parametrize(
    "title, kbs",
    [
        ("Intel - System - 10.1.45.9", []),
        ("Update (KB5143584) replacing KB5143207, see KB5143584", None),
        ("KB1, AKB5143584 and KB12345678901 are no KB number", []),
        ("update kb5143584", ["KB5143584"]),
        # A translated title: the letters touch the number.
        ("\u66f4\u65b0KB5143584\u7684\u7d2f\u79ef", ["KB5143584"]),
    ],
)
def test_the_kb_numbers_of_a_title(title, kbs):
    wanted = kbs if kbs is not None else ["KB5143584", "KB5143207"]
    entry = one(entry_xml(1, START, title))
    assert (entry["kb"], entry["title"]) == (wanted, title)


def test_a_long_title_is_cut_and_its_kb_numbers_kept():
    title = "x" * 280 + " (KB5143584) " + "y" * 20
    assert len(title) == 313
    entry = one(entry_xml(1, START, title))
    assert entry["title"] == "x" * 256 and entry["kb"] == ["KB5143584"]
    numbers = [f"KB{5000000 + n}" for n in range(20)]
    assert one(entry_xml(1, START, " ".join(numbers)))["kb"] == numbers[:16]


def test_a_title_s_entities_are_read_once():
    title = "R&D <Tools> &amp; more (KB5143584)"
    xml = entry_xml(1, START, title)
    assert "R&amp;D &lt;Tools&gt; &amp;amp; more" in xml
    assert one(xml)["title"] == title


def test_fields_are_read_by_name_whatever_their_order():
    xml = entry_xml(1, START, failed="0x800f0922")
    fields = re.findall(r"<Data .*?</Data>", xml)
    assert len(fields) == 5
    other = xml.replace("".join(fields), "".join(reversed(fields)))
    assert other != xml
    assert one(other) == one(xml)
    assert one(xml)["hresult"] == "0x800F0922"
    assert one(xml)["result"] == "failed"


def test_a_missing_field_is_null():
    entry = one(entry_xml(1, START, failed="", guid=None, revision=None))
    assert (entry["hresult"], entry["update_id"], entry["revision"]) == (None,) * 3
    assert entry["result"] == "failed"
    ticks = (START + 11644473600) * 10_000_000 + fraction(1)
    assert entry["key"] == hashlib.sha256(f"1|{ticks}|20||".encode()).hexdigest()
    # An install's own error field, were there one, is not a failure's.
    xml = entry_xml(1, START).replace(
        "<EventData>", "<EventData><Data Name='errorCode'>0x0</Data>"
    )
    assert one(xml)["hresult"] is None


@pytest.mark.parametrize("title", [None, "  "])
def test_an_entry_without_a_title_is_passed(title):
    """It names no update; the cursor goes past it all the same."""
    xml = entry_xml(9, START, title)
    found, cut, position, passed = events._take([(wu.event_record(xml), xml)])
    assert (found, cut, position["record_id"], passed) == ([], False, 9, 1)


def test_an_entry_of_another_id_is_passed():
    xml = entry_xml(9, START, event_id=43)
    assert events._take([(wu.event_record(xml), xml)])[0] == []


# --- The queries ----------------------------------------------------------------------


def test_the_filter_is_in_the_query():
    ids_only = (
        "*[System[Provider[@Name='Microsoft-Windows-WindowsUpdateClient'] and "
        "(EventID=19 or EventID=20)"
    )
    assert events.select() == ids_only + "]]"
    assert events.select(at=4090) == ids_only + " and EventRecordID>=4090]]"
    assert events.select(since=START + 0.9) == (
        ids_only + " and TimeCreated[@SystemTime>='2026-12-10T02:00:00.000Z']]]"
    )


def test_the_first_read_goes_back_30_days(monkeypatch, tmp_path):
    now = _inputs()["now"]
    log = Log(
        entry_xml(1, now - 30 * DAY - 2),
        entry_xml(2, now - 30 * DAY + 2),
        entry_xml(3, now - 60),
    )
    worker = make_worker(monkeypatch, tmp_path, log)
    assert ids(sent(worker)) == [2, 3]
    assert log.queries == [events.select(since=now - 30 * DAY)]
    # Then from the cursor's own record, retrieved again and not sent again.
    assert ids(sent(worker)) == []
    assert log.queries[1:] == [events.select(at=3)]


def fake_evtlog(batches):
    module = types.ModuleType("win32evtlog")
    module.EvtQueryChannelPath, module.EvtRenderEventXml = 1, 1
    module.EvtQueryForwardDirection, module.EvtQueryReverseDirection = 256, 512
    module.EvtQuery = MagicMock(return_value="handle")
    module.EvtNext = MagicMock(side_effect=batches)
    module.EvtRender = MagicMock(side_effect=lambda event, flags: event)
    return module


def test_the_backend_reads_the_system_log_as_it_is_asked():
    first, second, third = many(3)
    module = fake_evtlog([(first, second), (third,), ()])
    with patch.dict("sys.modules", {"win32evtlog": module}):
        found = wu.WindowsBackend().system_log("query")
        record, xml = next(found)
        assert (record["record_id"], xml) == (1, first)
        # One batch asked for, one event rendered: a cut read stops there.
        assert module.EvtNext.call_count == module.EvtRender.call_count == 1
        assert [record["record_id"] for record, _ in found] == [2, 3]
        module.EvtQuery.assert_called_once_with("System", 257, "query")
        module.EvtNext.assert_called_with("handle", 100)
        module.EvtNext.side_effect = [()]
        assert list(wu.WindowsBackend().system_log("q", newest_first=True)) == []
        module.EvtQuery.assert_called_with("System", 513, "q")


@pytest.fixture
def pauses(monkeypatch):
    """The waits before a second try, noted and not waited."""
    waits = []
    monkeypatch.setattr(wu, "time", MagicMock(wraps=time, sleep=waits.append))
    return waits


def rendering(entries, broken, times=2):
    """A win32evtlog over `entries`, where those of `broken` do not render the
    first `times` they are asked for."""
    left = list(entries)
    asked = Counter()

    def render(event, flags):
        asked[event] += 1
        if event in broken and asked[event] <= times:
            raise OSError(15007, f"could not be rendered: {event}")
        return event

    def batch(handle, count):
        taken, left[:] = tuple(left[:count]), left[count:]
        return taken

    module = fake_evtlog(())
    module.EvtNext, module.EvtRender = batch, render
    return patch.dict("sys.modules", {"win32evtlog": module})


@pytest.mark.parametrize("place, last", [(1, 4), (2, 4), (4, 3)])
def test_an_entry_that_does_not_render_hides_no_other(
    place, last, cursor, errors, pauses
):
    """At the first place, in the middle, at the end: the others are sent, and
    the cursor stands on the last one that reads."""
    entries = many(4)
    history = events.UpdateHistory(str(cursor))
    backend = wu.WindowsBackend()
    with rendering(entries, {entries[place - 1]}):
        found, cut = history.read(backend)
    assert [row["record_id"] for row in found] == [n for n in range(1, 5) if n != place]
    assert cut is False and history.pending["record_id"] == last
    line = "windows_update: history: 1 entries passed over"
    assert [level for level, text in errors if text == line] == ["error"]
    assert pauses == [0.5]


def test_an_entry_that_renders_the_second_time_is_sent(cursor, errors, pauses):
    entries = many(3)
    history = events.UpdateHistory(str(cursor))
    with rendering(entries, {entries[1]}, times=1):
        found, cut = history.read(wu.WindowsBackend())
    assert [row["record_id"] for row in found] == [1, 2, 3] and cut is False
    assert pauses == [0.5]
    assert not [text for _, text in errors if "passed" in text]


def test_the_5001st_entry_that_does_not_render_costs_nothing(cursor, errors, pauses):
    entries = many(5002, title="KB5143584")
    history = events.UpdateHistory(str(cursor))
    with rendering(entries, {entries[5000]}):
        found, cut = history.read(wu.WindowsBackend())
    assert len(found) == 5000 and cut is True
    history.commit()
    # The next read starts at the cursor's record, and passes over it.
    with rendering(entries[4999:], {entries[5000]}):
        found, cut = history.read(wu.WindowsBackend())
    assert [row["record_id"] for row in found] == [5002] and cut is False


def test_a_query_or_a_batch_that_fails_is_a_log_unread(cursor, errors):
    for call in ("EvtQuery", "EvtNext"):
        module = fake_evtlog(())
        setattr(module, call, MagicMock(side_effect=OSError(5, "denied")))
        with patch.dict("sys.modules", {"win32evtlog": module}):
            history = events.UpdateHistory(str(cursor))
            assert history.read(wu.WindowsBackend()) == (None, False)


def test_the_entries_passed_over_are_counted_and_never_quoted(
    monkeypatch, cursor, errors, pauses
):
    """Each has a mark of its own, that no line of the log repeats."""
    monkeypatch.setattr(
        wu, "log", lambda line, level="info": errors.append((level, line))
    )
    entries = [
        "<Event>MARK-unparsed</Event>",
        entry_xml(1, START, title=None, guid="MARK-untitled", failed="0x800f0922"),
        entry_xml(2, START, title="MARK-undated").replace("SystemTime", "OtherTime"),
        entry_xml(3, START, title="MARK-unrendered"),
        *many(1, first=4),
    ]
    assert ["MARK-" in entry for entry in entries] == [True] * 4 + [False]
    history = events.UpdateHistory(str(cursor))
    for _ in range(2):
        with rendering(entries, {entries[3]}):
            assert len(history.read(wu.WindowsBackend())[0]) == 1
    # The same again is not said as loudly every hour.
    line = "windows_update: history: 4 entries passed over"
    assert [said for said in errors if "passed" in said[1]] == [
        ("error", line),
        ("debug", line),
    ]
    assert not [text for _, text in errors if "mark-" in text.lower()]
    errors.clear()
    with rendering(many(1, first=4), ()):
        history.read(wu.WindowsBackend())
    assert not [text for _, text in errors if "passed" in text]


# --- The bounds -----------------------------------------------------------------------


def test_a_read_is_cut_at_5000_entries_and_goes_on(monkeypatch, tmp_path):
    log = Log(*many(12_000, title="KB5143584"))
    worker = make_worker(monkeypatch, tmp_path, log)
    seen = []
    for size, more in ((5000, True), (5000, True), (2000, False)):
        message = sent(worker)
        assert len(message["history_events"]) == size
        assert message["truncated"]["history_events"] is more
        assert worker._draining() is more
        seen += ids(message)
    assert seen == list(range(1, 12_001))


def test_exactly_5000_entries_are_not_cut():
    found, cut, *_ = events._take(
        [(wu.event_record(x), x) for x in many(5000, title="KB5143584")]
    )
    assert (len(found), cut) == (5000, False)


def test_an_entry_that_does_not_read_counts_against_the_bound():
    log = Log(*many(1), *["<Event>broken</Event>"] * 5000, *many(1, first=9000))
    found, cut, position, _ = events._take(log.system_log(events.select()))
    assert [entry["record_id"] for entry in found] == [1]
    assert cut is True and position["record_id"] == 1
    assert log.retrieved == 5001


def test_a_log_where_nothing_reads_is_unread(errors, cursor):
    """Never a cut list the next read would cut at the same place for ever."""
    log = Log(*["<Event>broken</Event>"] * 5001)
    assert events.UpdateHistory(str(cursor)).read(log) == (None, False)
    assert errors == [("error", "windows_update: history not read: no entry reads")]


def test_a_read_is_cut_at_its_bytes(monkeypatch, tmp_path):
    log = Log(*many(1000, title="\u66f4" * 256))
    worker = make_worker(monkeypatch, tmp_path, log)
    message = sent(worker)
    size = len(json.dumps(message["history_events"]))
    one_more = len(json.dumps(message["history_events"][-1])) + 2
    assert size <= 1_500_000 < size + one_more
    assert message["truncated"]["history_events"] is True
    first = ids(message)
    assert first + ids(sent(worker)) == list(range(1, 1001))


def test_the_list_is_counted_apart_from_the_body_budget(monkeypatch, tmp_path):
    """The rest of the payload is cut as if the history were not there."""
    seen = []
    fit_budget = wu.fit_budget
    monkeypatch.setattr(
        wu,
        "fit_budget",
        lambda payload: seen.append(set(payload)) or fit_budget(payload),
    )
    message = sent(make_worker(monkeypatch, tmp_path, Log(*many(3))))
    assert ids(message) == [1, 2, 3]
    assert len(seen) == 1 and "history_events" not in seen[0]


# --- The cursor -------------------------------------------------------------------------


def raising(_message):
    raise OSError("unreachable")


@pytest.mark.parametrize(
    "answer",
    [
        CONTRACT["ack"]["over_the_cap"],
        {"status": "ok", "history_events": "ignored"},
        {"status": "ignored", "history_events": "stored"},
        {"status": "ok"},
        ["stored"],
        None,
        raising,
    ],
)
def test_only_stored_moves_the_cursor(answer, monkeypatch, tmp_path, cursor):
    log = Log(*many(3))
    send = answer if callable(answer) else (lambda message: answer)
    worker = make_worker(monkeypatch, tmp_path, log, MagicMock(side_effect=send))
    first = sent(worker)
    assert ids(first) == [1, 2, 3]
    assert not cursor.exists() and worker._draining() is False
    # Sent again whole under the same keys, never as the unchanged ping, even
    # to a server that stored the rest of the payload.
    again = sent(worker, {**CONFIG, "apt_state_hash": first["hash"]})
    assert again == first
    worker._send = MagicMock(return_value=dict(STORED))
    sent(worker)
    assert json.loads(cursor.read_text())["record_id"] == 3
    assert ids(sent(worker)) == []


def test_an_unread_log_keeps_the_cursor(monkeypatch, tmp_path, cursor):
    log = Log(*many(3))
    worker = make_worker(monkeypatch, tmp_path, log)
    sent(worker)
    before = cursor.read_bytes()
    log.entries += many(1, first=4)
    log.error = OSError(5, "denied")
    assert sent(worker)["history_events"] is None
    assert cursor.read_bytes() == before
    log.error = None
    assert ids(sent(worker)) == [4]


def test_an_unread_log_never_moves_the_cursor_of_an_earlier_read(
    monkeypatch, tmp_path, cursor
):
    """The first read's entries never reached the server; an answer to a later
    message without a list says nothing of them."""
    log = Log(*many(3))
    worker = make_worker(monkeypatch, tmp_path, log, MagicMock(return_value=None))
    assert ids(sent(worker)) == [1, 2, 3]
    worker._send = MagicMock(return_value=dict(STORED))
    log.error = OSError(5, "denied")
    assert sent(worker)["history_events"] is None
    assert not cursor.exists()
    log.error = None
    assert ids(sent(worker)) == [1, 2, 3]


def test_a_cut_read_that_was_not_stored_waits_for_the_hour(monkeypatch, tmp_path):
    monkeypatch.setattr(events, "MAX_EVENTS", 2)
    worker = make_worker(monkeypatch, tmp_path, Log(*many(5)))
    sent(worker)
    assert worker._draining() is True
    worker._send = MagicMock(return_value={"status": "ok"})
    assert ids(sent(worker)) == [3, 4]
    assert worker._draining() is False


def test_the_cursor_survives_a_restart(monkeypatch, tmp_path, cursor):
    log = Log(*many(3))
    sent(make_worker(monkeypatch, tmp_path, log))
    assert sorted(os.listdir(tmp_path)) == [events.CURSOR_FILE]
    log.entries += many(2, first=4)
    assert ids(sent(make_worker(monkeypatch, tmp_path, log))) == [4, 5]


def test_a_cleared_log_is_read_again_whole(monkeypatch, tmp_path, errors):
    """Its numbers start again: another record may bear the cursor's."""
    log = Log(*many(3))
    worker = make_worker(monkeypatch, tmp_path, log)
    sent(worker)
    log.entries = [entry_xml(n, START + 5000 + n) for n in range(1, 6)]
    assert ids(sent(worker)) == [1, 2, 3, 4, 5]
    assert log.queries[-2:] == [events.select(at=3), events.select()]
    assert ids(sent(worker)) == []
    line = "windows_update: the log no longer holds the last entry read"
    assert [level for level, text in errors if text == line] == ["debug"]


def test_a_cleared_log_with_nothing_yet(monkeypatch, tmp_path):
    log = Log(*many(3))
    worker = make_worker(monkeypatch, tmp_path, log)
    sent(worker)
    log.entries = []
    assert ids(sent(worker)) == []
    log.entries = [entry_xml(1, START + 5000)]
    assert ids(sent(worker)) == [1]


def test_a_wrapped_log_is_read_again_whole(monkeypatch, tmp_path):
    """The cursor's record was dropped by a full log; what the log still
    holds is sent, its oldest entries included."""
    log = Log(*many(3))
    worker = make_worker(monkeypatch, tmp_path, log)
    first = sent(worker)
    log.entries = [entry_xml(7, START - 40 * DAY), *many(1, first=8)]
    assert ids(sent(worker)) == [7, 8]
    # An entry read twice keeps its key.
    log.entries = [*many(3), *many(1, first=9)]
    again = sent(worker)["history_events"]
    assert again[:3] == first["history_events"]


GOOD = {"version": 1, "record_id": 2, "ticks": 3}


@pytest.mark.parametrize(
    "raw",
    [
        b"",
        b"{",
        b"\xff",
        b"[]",
        b"null",
        json.dumps({**GOOD, "version": 2}).encode(),
        json.dumps({**GOOD, "record_id": -1}).encode(),
        json.dumps({**GOOD, "ticks": True}).encode(),
        json.dumps({**GOOD, "more": 1}).encode(),
        json.dumps({"version": 1, "record_id": 2}).encode(),
        json.dumps(GOOD).encode() + b" " * 4096,
    ],
)
def test_a_cursor_not_as_the_agent_wrote_it_is_ignored(raw, cursor, errors):
    cursor.write_bytes(raw)
    assert events.load_cursor(str(cursor)) is None
    assert errors == [
        ("error", "windows_update: ignoring an unreadable history cursor")
    ]
    cursor.write_text(json.dumps(GOOD))
    assert events.load_cursor(str(cursor)) == GOOD


def test_a_cursor_that_cannot_be_opened_is_no_first_read(
    monkeypatch, tmp_path, cursor, errors
):
    """Entries older than the first read's 30 days still wait behind it."""
    assert events.load_cursor(str(cursor)) is None and errors == []
    now = _inputs()["now"]
    log = Log(entry_xml(1, now - 50 * DAY))
    cursor.write_text(json.dumps(events._position(wu.event_record(log.entries[0]))))
    before = cursor.read_bytes()
    log.entries += [entry_xml(2, now - 40 * DAY), entry_xml(3, now - 60)]
    worker = make_worker(monkeypatch, tmp_path, log)
    with monkeypatch.context() as denied:
        refuse = MagicMock(side_effect=PermissionError(13, "denied"))
        denied.setattr(events.os, "open", refuse)
        assert sent(worker)["history_events"] is None
    assert errors == [
        ("error", "windows_update: history not read: its cursor cannot be opened")
    ]
    assert log.queries == [] and cursor.read_bytes() == before
    assert ids(sent(worker)) == [2, 3]


def test_a_cursor_file_that_blocks_is_under_the_read_s_bound(
    monkeypatch, tmp_path, errors
):
    # A very large log on a slow disk is read within it.
    assert events.TIMEOUT == 120
    release = threading.Event()
    monkeypatch.setattr(events, "load_cursor", lambda path: release.wait(10) and None)
    monkeypatch.setattr(events, "TIMEOUT", 0.2)
    worker = make_worker(monkeypatch, tmp_path, Log(*many(1)))
    started = time.monotonic()
    try:
        message = sent(worker)
    finally:
        release.set()
    assert time.monotonic() - started < 5
    assert message["status"] == "ok" and message["history_events"] is None


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="no FIFO on Windows")
def test_a_cursor_that_is_no_file_never_blocks(cursor, errors):
    os.mkfifo(cursor)
    assert events.load_cursor(str(cursor)) is None
    # And held open by a writer that says nothing.
    writer = os.open(cursor, os.O_RDWR)
    try:
        assert events.load_cursor(str(cursor)) is None
    finally:
        os.close(writer)
    assert len(errors) == 2


def test_a_cursor_that_cannot_be_written_is_kept_in_memory(
    monkeypatch, tmp_path, cursor, errors
):
    log = Log(*many(2))
    worker = make_worker(monkeypatch, tmp_path, log)
    replace_file = events.replace_file
    monkeypatch.setattr(
        events, "replace_file", MagicMock(side_effect=OSError(28, "full"))
    )
    assert ids(sent(worker)) == [1, 2]
    log.entries += many(1, first=3)
    assert ids(sent(worker)) == [3]
    line = "windows_update: cannot save the history cursor: full"
    assert [level for level, text in errors if text == line] == ["error", "debug"]
    monkeypatch.setattr(events, "replace_file", replace_file)
    log.entries += many(1, first=4)
    assert ids(sent(worker)) == [4]
    assert json.loads(cursor.read_text())["record_id"] == 4


# --- A log that fails or blocks ------------------------------------------------------------


def test_a_failing_log_costs_only_its_own_section(monkeypatch, tmp_path, errors):
    log = Log()
    log.error = OSError(5, "a title from the log")
    worker = make_worker(monkeypatch, tmp_path, log)
    message = sent(worker)
    today = wu.collect(Log())
    assert message.pop("history_events") is None
    assert message["truncated"].pop("history_events") is False
    assert {**message, "hash": None} == {**today, "hash": None}
    sent(worker)
    line = "windows_update: history not read: OSError"
    assert errors == [("error", line), ("debug", line)]


def test_a_log_that_blocks_never_costs_the_pass(monkeypatch, tmp_path, cursor, errors):
    """It blocks for longer than the whole pass may take: the pass has
    answered before the log is asked anything."""
    log = Log(*many(3))
    worker = make_worker(monkeypatch, tmp_path, log)
    log.release = threading.Event()
    monkeypatch.setattr(wu, "PASS_TIMEOUT", 1)
    monkeypatch.setattr(events, "TIMEOUT", 1.5)
    message = sent(worker)
    assert message["status"] == "ok" and message["os"] == wu.collect(Log())["os"]
    assert message["history_events"] is None
    # While that read is still there, no second one starts.
    started = time.monotonic()
    assert sent(worker)["history_events"] is None
    assert time.monotonic() - started < 1
    assert len(log.queries) == 1
    # Once the log answers, the abandoned read ends and moves nothing.
    stalled = worker._history._stalled
    log.release.set()
    stalled.join(5)
    assert not stalled.is_alive()
    assert worker._history.pending is None and not cursor.exists()
    assert ids(sent(worker)) == [1, 2, 3]
    assert [text for level, text in errors if level == "error"] == [
        "windows_update: history not read: no answer within 1.5s",
        "windows_update: history not read: an earlier read still runs",
    ]


def test_a_pass_that_failed_asks_nothing_of_the_log(monkeypatch):
    log = Log(*many(1))
    monkeypatch.setattr(wu, "PASS_TIMEOUT", 0.05)
    monkeypatch.setattr(wu, "_pass", lambda backend, pending: time.sleep(0.5))
    history = MagicMock()
    assert wu.read(log, history=history)["reason"] == "timeout"
    history.read.assert_not_called()


def test_the_read_says_what_it_took(cursor, errors):
    events.UpdateHistory(str(cursor)).read(Log(*many(3)))
    assert len(errors) == 1
    assert re.fullmatch(r"windows_update: history: 3 entries in \d+ ms", errors[0][1])


# --- The hash and the unchanged message ---------------------------------------------------------


def test_the_hash_covers_the_history():
    payload = wu.collect(Log())
    row = one(entry_xml(1, START))
    hashes = {
        payload["hash"],
        wu.with_history(payload, None, False)["hash"],
        wu.with_history(payload, [], False)["hash"],
        wu.with_history(payload, [row], False)["hash"],
        wu.with_history(payload, [row], True)["hash"],
        wu.with_history({**payload, "hash": "0" * 64}, [], False)["hash"],
    }
    assert len(hashes) == 6
    assert all(re.fullmatch(r"[0-9a-f]{64}", digest) for digest in hashes)


def test_unchanged_only_when_the_read_found_nothing_new(monkeypatch, tmp_path):
    log = Log(*many(1))
    worker = make_worker(monkeypatch, tmp_path, log)
    assert ids(sent(worker)) == [1]
    empty = sent(worker)
    assert empty["history_events"] == []
    stored = {**CONFIG, "apt_state_hash": empty["hash"]}
    assert sent(worker, stored) == {
        "hash": empty["hash"],
        "unchanged": True,
        "manager": "windows_update",
    }
    log.entries += many(1, first=2)
    assert ids(sent(worker, stored)) == [2]


def test_a_cut_read_is_never_sent_as_unchanged(monkeypatch, tmp_path, cursor):
    """Two cut reads without an entry to send have the same hash: the second
    one's cursor must move too, or what follows waits for ever."""
    monkeypatch.setattr(events, "MAX_EVENTS", 2)
    log = Log(*many(4, title=None), *many(1, first=5))
    worker = make_worker(monkeypatch, tmp_path, log)
    first = sent(worker)
    assert first["history_events"] == []
    stored = {**CONFIG, "apt_state_hash": first["hash"]}
    assert sent(worker, stored) == first
    assert json.loads(cursor.read_text())["record_id"] == 4
    assert ids(sent(worker, stored)) == [5]


def test_the_unchanged_message_moves_no_cursor(monkeypatch, tmp_path):
    worker = make_worker(monkeypatch, tmp_path, Log())
    worker._history = MagicMock(more=False)
    worker._acknowledge({"hash": "h", "unchanged": True}, dict(STORED))
    worker._history.commit.assert_not_called()
    worker._acknowledge({"hash": "h", "history_events": []}, dict(STORED))
    worker._history.commit.assert_called_once_with()


# --- The worker ------------------------------------------------------------------------------------


def test_the_key_appearing_or_going_reads_at_once(monkeypatch, tmp_path):
    worker = make_worker(monkeypatch, tmp_path, Log())
    assert worker._wakes == 1
    for wakes, config in ((2, {"windows_update": True}), (3, CONFIG)):
        worker._next_run = time.monotonic() + 3600
        worker._wake.clear()
        worker.update(config, False)
        assert worker._wakes == wakes and worker._next_run == 0.0
        assert worker._wake.is_set()
        worker._wake.clear()
        worker.update(dict(config, apt_state_hash="h"), False)
        assert worker._wakes == wakes and not worker._wake.is_set()


@pytest.mark.parametrize("asked", [CONFIG, {"windows_update": True}])
def test_a_payload_read_under_the_other_setting_is_not_posted(
    asked, monkeypatch, tmp_path, cursor
):
    log = Log(*many(1))
    worker = make_worker(monkeypatch, tmp_path, log)
    worker.update(asked, False)
    other = {"windows_update": True} if asked is CONFIG else CONFIG

    def switch(backend, pending):
        worker.update(other, False)
        return wu.collect(backend, pending)

    monkeypatch.setattr(wu, "_pass", switch)
    assert worker.cycle(asked, False) is True
    worker._send.assert_not_called()
    assert not cursor.exists() and worker._next_run == 0.0


def test_a_cut_read_goes_on_at_the_drain_interval(monkeypatch, tmp_path):
    monkeypatch.setattr(events, "MAX_EVENTS", 2)
    worker = make_worker(monkeypatch, tmp_path, Log(*many(3)))
    intervals = []

    def wait(timeout=None):
        intervals.append(timeout)
        if len(intervals) < 4:
            with worker._lock:
                worker._next_run = min(worker._next_run, time.monotonic())
        else:
            worker._stop_event.set()

    worker._wake = MagicMock(wait=wait)
    worker.run()
    # At once, then what is left, then an hour later.
    assert intervals[0] == 0.0
    # (t + 3600) - t can round to just above 3600 when the clock stood still.
    assert wu.PASS_TIMEOUT < 600 - 5 < intervals[1] <= 600 + 1e-6
    assert 3600 - 5 < intervals[2] <= 3600 + 1e-6


# --- --dry-run ----------------------------------------------------------------------------------------


def test_the_dry_run_shows_the_last_entries_and_touches_no_cursor(
    monkeypatch, tmp_path
):
    log = Log(*many(30))
    monkeypatch.setattr(wu, "WindowsBackend", lambda: log)
    monkeypatch.setattr(
        events, "load_cursor", MagicMock(side_effect=AssertionError("read"))
    )
    payload = wu.dry_run_payload(CONFIG)
    assert ids(payload) == list(range(11, 31))
    assert payload["truncated"]["history_events"] is True
    assert log.retrieved == 21
    log.entries = log.entries[:20]
    payload = wu.dry_run_payload(CONFIG)
    assert ids(payload) == list(range(1, 21))
    assert payload["truncated"]["history_events"] is False
    assert "history_events" not in wu.dry_run_payload({"windows_update": True})
