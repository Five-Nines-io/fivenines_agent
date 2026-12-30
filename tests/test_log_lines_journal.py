"""log_lines_journal.py: what an entry says, and journalctl as a child, here a
small program of the tests that takes its name."""

import json
import os
import subprocess
import sys
import time

import pytest

from fivenines_agent import log_lines_journal
from fivenines_agent.log_lines_journal import (
    LOST,
    PLACE_FIELDS,
    File,
    Journal,
    JournalError,
    Moment,
    Place,
    read_entry,
    read_file,
    span,
)

# Linux alone has a journal: the agent starts none of it on Windows
# (test_log_lines_agent.py).
pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="no journal")

BOOT = "ab" * 16
UNITS = ["a.service", "b.service"]


def line(text="hello", **fields):
    entry = {
        "__CURSOR": "s=1;i=2",
        "__REALTIME_TIMESTAMP": "1798570000000123",
        "__MONOTONIC_TIMESTAMP": "5000000",
        "_BOOT_ID": BOOT,
        "_SYSTEMD_UNIT": "a.service",
        "MESSAGE": text,
        **fields,
    }
    return json.dumps(entry)


@pytest.fixture
def journalctl(tmp_path, monkeypatch):
    """Makes the program that is started: a shell's text, whose arguments are
    kept in `asked`."""
    folder = tmp_path / "bin"
    folder.mkdir()
    asked = tmp_path / "asked"
    monkeypatch.setenv("PATH", f"{folder}:{os.environ['PATH']}")

    def make(text):
        path = folder / "journalctl"
        path.write_text(f'#!/bin/sh\necho "$@" >> {asked}\n{text}\n')
        path.chmod(0o755)
        return asked

    return make


def printing(tmp_path, *lines):
    path = tmp_path / "entries"
    path.write_bytes(b"".join(x if isinstance(x, bytes) else x.encode() for x in lines))
    return f"cat {path}"


# --- An entry -----------------------------------------------------------------


def test_an_entry():
    entry = read_entry(line(PRIORITY="3", SYSLOG_IDENTIFIER="web", _PID="7"), BOOT)
    assert entry == (
        "s=1;i=2",
        1798570000000123,
        5.0,
        "a.service",
        3,
        "web",
        7,
        ("7", "None"),
        "hello",
        BOOT,
        5_000_000,
        ("7",),
        False,
    )


def test_an_entry_of_another_boot_is_as_old_as_the_clock_says():
    ago = int((time.time() - 100) * 1e6)
    entry = read_entry(line(__REALTIME_TIMESTAMP=str(ago)), "another")
    assert time.monotonic() - entry.born == pytest.approx(100, abs=5)
    ahead = int((time.time() + 100) * 1e6)
    entry = read_entry(line(__REALTIME_TIMESTAMP=str(ahead)), "another")
    assert entry.born <= time.monotonic()


@pytest.mark.parametrize(
    "text",
    [
        "",
        "-- No entries --",
        "[]",
        "{}",
        '{"__CURSOR": "a"}',
        '{"__CURSOR": 1, "__REALTIME_TIMESTAMP": "1"}',
        '{"__CURSOR": "a", "__REALTIME_TIMESTAMP": "x"}',
        '{"__CURSOR": "a", "__REALTIME_TIMESTAMP": "\u00b2"}',
        pytest.param("[" * 100_000, id="deep nesting"),
    ],
)
def test_what_is_no_entry(text):
    assert read_entry(text, BOOT) is None


@pytest.mark.parametrize(
    "message, text",
    [
        ([99, 233], "c\ufffd"),
        ([300], ""),
        ([], ""),
        (None, ""),
        (["one", "two"], "one"),
        ([[111, 107], "two"], "ok"),
        ([None], ""),
        (5, ""),
    ],
)
def test_the_text_of_an_entry(message, text):
    assert read_entry(line(message), BOOT).text == text


@pytest.mark.parametrize(
    "fields, unit",
    [
        ({"UNIT": "b.service"}, "a.service"),
        ({"UNIT": "b.service", "_PID": "12"}, "a.service"),
        ({"UNIT": "b.service", "_PID": "1"}, "b.service"),
        ({"UNIT": ["b.service", "c"], "_PID": "1"}, "a.service"),
        ({"_SYSTEMD_UNIT": None}, ""),
        ({"_SYSTEMD_UNIT": ["a.service", "b.service"]}, ""),
        ({"OBJECT_SYSTEMD_UNIT": "b.service", "COREDUMP_UNIT": "b"}, "a.service"),
    ],
)
def test_whose_an_entry_is(fields, unit):
    assert read_entry(line(**fields), BOOT).unit == unit


def test_the_boot(monkeypatch):
    assert len(log_lines_journal._boot_id()) == 32
    monkeypatch.setattr("builtins.open", lambda *a, **k: open_nothing())

    def open_nothing():
        raise FileNotFoundError

    assert log_lines_journal._boot_id() == ""


# --- journalctl --------------------------------------------------------------------


def test_what_journalctl_is_asked(tmp_path, journalctl):
    asked = journalctl(printing(tmp_path, line(), "\n"))
    journal = Journal(lambda: False)
    journal._boot_id = "ab"
    assert [e.text for e in journal.back()] == ["hello"]
    assert journal.last_of("cd").text == "hello"
    assert journal.first_from("s=1", "ab").text == "hello"
    assert journal.first_from(None, "").text == "hello"
    assert [e.text for e in journal.after(Place("s=1", 5), UNITS, "ab")] == ["hello"]
    assert [e.text for e in journal.after(Place(None, 5), UNITS, "")] == ["hello"]
    marks = "_LINE_BREAK=line-max", "_LINE_BREAK=pid-change"
    assert [e.text for e in journal.before("s=1", UNITS, "ab", *marks)] == ["hello"]
    always = "--no-pager -q -a -o json --output-fields="
    # Of an entry that can be anybody's, the place alone.
    place = f"{always}{PLACE_FIELDS} "
    always += log_lines_journal.FIELDS + " "
    written = "_SYSTEMD_UNIT=a.service _SYSTEMD_UNIT=b.service "
    said = "_PID=1 UNIT=a.service UNIT=b.service"
    more = " ".join(["_BOOT_ID=ab", *marks])
    assert asked.read_text().splitlines() == [
        place + "-r _BOOT_ID=ab",
        place + "-n 1 _BOOT_ID=cd",
        place + "--cursor=s=1 _BOOT_ID=ab",
        place[:-1],
        f"{always}--cursor=s=1 {written}_BOOT_ID=ab + {said} _BOOT_ID=ab",
        f"{always}{written}+ {said}",
        f"{always}-r --cursor=s=1 {written}{more} + {said} {more}",
    ]


@pytest.mark.parametrize("nice", [True, False])
def test_journalctl_goes_last(tmp_path, journalctl, monkeypatch, nice):
    journalctl('printf \'{"__CURSOR": "%s", "__REALTIME_TIMESTAMP": "1"}\\n\' $(nice)')
    if not nice:
        monkeypatch.setattr(log_lines_journal.shutil, "which", lambda name: None)
    mine = os.nice(0)
    cursor = int(Journal(lambda: False).last_of(BOOT).cursor)
    assert cursor == (min(19, mine + 19) if nice else mine)


def test_the_boots_of_the_journal(tmp_path, journalctl):
    one, two = "0a" * 16, "0b" * 16
    asked = journalctl(printing(tmp_path, f"{one}\nodd\n{two}\n"))
    assert Journal(lambda: False).boots() == [one, two]
    assert asked.read_text().split()[-2:] == ["-F", "_BOOT_ID"]


def test_an_empty_journal(journalctl):
    journalctl("exit 0")
    assert Journal(lambda: False).last_of(BOOT) is None


def test_a_journalctl_of_before_output_fields(tmp_path, journalctl):
    asked = journalctl(
        'case "$*" in *output-fields*) exit 1;; esac\n'
        + printing(tmp_path, line(), "\n")
    )
    journal = Journal(lambda: False)
    for _ in range(5):
        assert journal.last_of(BOOT).text == "hello"
    both, whole = [True, False], [False]
    tried = [("output-fields" in x) for x in asked.read_text().splitlines()]
    assert tried == both * log_lines_journal.WHOLE_TRIES + whole * 2


def test_one_failure_does_not_make_it_an_old_one(tmp_path, journalctl):
    asked = journalctl(
        f'case "$*" in *output-fields*) [ -e {tmp_path}/ok ] || exit 1;; esac\n'
        + printing(tmp_path, line(), "\n")
    )
    journal = Journal(lambda: False)
    for ok in (False, False, True, False, False, True):
        (tmp_path / "ok").touch() if ok else (tmp_path / "ok").unlink(True)
        asked.write_text("")
        assert journal.last_of(BOOT).text == "hello"
        assert len(asked.read_text().splitlines()) == (1 if ok else 2)


def test_what_came_whole_is_read_as_an_old_one_s(tmp_path, journalctl):
    """Whether or not it is one: a line of that length may go on."""
    text = line("m" * 2048, _TRANSPORT="stdout")
    journalctl(
        'case "$*" in *output-fields*) exit 1;; esac\n' + printing(tmp_path, text, "\n")
    )
    journal = Journal(lambda: False)
    assert [journal.last_of(BOOT).broken for _ in range(5)] == [True] * 5


def test_a_journalctl_that_fails(tmp_path, journalctl):
    asked = journalctl("exit 3")
    journal = Journal(lambda: False)
    with pytest.raises(JournalError, match="^journalctl ended with 3$"):
        journal.last_of(BOOT)
    # Both ways were tried, and the next one tries both again.
    assert len(asked.read_text().splitlines()) == 2
    assert not journal._whole
    journalctl(printing(tmp_path, line(), "\n") + "\nexit 4")
    entries = journal.after(Place("a", 1), UNITS, BOOT)
    assert next(entries).text == "hello"
    with pytest.raises(JournalError, match="ended with 4"):
        next(entries)


def test_no_journalctl_at_all(monkeypatch, tmp_path):
    monkeypatch.setenv("PATH", str(tmp_path))
    with pytest.raises(JournalError, match="^journalctl: FileNotFoundError$"):
        Journal(lambda: False).last_of(BOOT)


def test_an_entry_over_the_limit_is_lost(tmp_path, journalctl, monkeypatch):
    monkeypatch.setattr(log_lines_journal, "ENTRY_MAX_BYTES", 100_000)
    big = line("x" * 300_000)
    journalctl(printing(tmp_path, line("a"), "\n", big, "\n", line("b"), "\n", big))
    entries = list(Journal(lambda: False).after(Place("a", 1), UNITS, BOOT))
    assert [e if e is LOST else e.text for e in entries] == ["a", LOST, "b"]


def test_a_long_entry_comes_whole(tmp_path, journalctl):
    texts = ["x" * 200_000, "", "y" * 65_536, "z"]
    journalctl(printing(tmp_path, *(line(text) + "\n" for text in texts)))
    entries = Journal(lambda: False).after(Place("a", 1), UNITS, BOOT)
    assert [entry.text for entry in entries] == texts


def _children():
    """Those of this process, but for a dead one nobody waited for."""
    found = subprocess.run(
        ["ps", "-o", "stat=,args=", "--ppid", str(os.getpid())],
        capture_output=True,
        text=True,
    )
    return [x for x in found.stdout.splitlines() if "journalctl" in x]


def test_the_reader_leaves_and_journalctl_is_killed(tmp_path, journalctl):
    journalctl(f"while :; do {printing(tmp_path, line(), chr(10))}; done")
    journal = Journal(lambda: False)
    entries = journal.after(Place("a", 1), UNITS, BOOT)
    assert [next(entries).text for _ in range(500)] == ["hello"] * 500
    entries.close()
    assert _children() == [] and journal._stuck is None


def test_a_silent_journalctl_is_killed(journalctl, monkeypatch):
    monkeypatch.setattr(log_lines_journal, "SILENCE", 0.3)
    monkeypatch.setattr(log_lines_journal, "LOOK", 0.05)
    journalctl("exec sleep 30")
    began = time.monotonic()
    with pytest.raises(JournalError, match="said nothing for 0.3s"):
        Journal(lambda: False).last_of(BOOT)
    assert time.monotonic() - began < 5 and _children() == []


def test_the_time_of_the_reader_is_no_silence(tmp_path, journalctl, monkeypatch):
    monkeypatch.setattr(log_lines_journal, "SILENCE", 0.3)
    monkeypatch.setattr(log_lines_journal, "LOOK", 0.05)
    one = printing(tmp_path, line(), "\n")
    journalctl(f"{one}\nsleep 0.1\n{one}")
    texts = []
    for entry in Journal(lambda: False).after(Place("a", 1), UNITS, BOOT):
        texts.append(entry.text)
        time.sleep(0.5)
    assert texts == ["hello", "hello"]


def test_a_stop_ends_the_reading(journalctl, monkeypatch):
    journalctl("exec sleep 30")
    stops = iter([False, False, True, True, True])
    began = time.monotonic()
    with pytest.raises(JournalError, match="the agent stops"):
        Journal(lambda: next(stops)).last_of(BOOT)
    assert time.monotonic() - began < 5 and _children() == []


class Held:
    """A child that the kernel does not let die."""

    def __init__(self, stdout):
        self.stdout = stdout
        self.dead = False
        self.kills = 0

    def poll(self):
        return 0 if self.dead else None

    def kill(self):
        self.kills += 1

    def wait(self, timeout):
        raise subprocess.TimeoutExpired("journalctl", timeout)


def test_one_that_does_not_die_is_the_only_one(tmp_path, journalctl, monkeypatch):
    journalctl(printing(tmp_path, line(), "\n"))
    real, held = subprocess.Popen, []

    def start(*args, **kwargs):
        held.append(Held(open(os.devnull, "rb")))
        return held[-1]

    monkeypatch.setattr(log_lines_journal.subprocess, "Popen", start)
    journal = Journal(lambda: False)
    journal._whole = log_lines_journal.WHOLE_TRIES
    with pytest.raises(JournalError, match="does not end"):
        journal.last_of(BOOT)
    assert held[0].kills == 1 and held[0].stdout.closed
    with pytest.raises(JournalError, match="an earlier journalctl does not end"):
        journal.last_of(BOOT)
    assert len(held) == 1
    held[0].dead = True
    monkeypatch.setattr(log_lines_journal.subprocess, "Popen", real)
    assert journal.last_of(BOOT).text == "hello"


def test_a_place_that_cannot_be_read():
    """journalctl before systemd 236 gives an entry whole, whatever is asked."""
    journal = Journal(lambda: False)
    line = b'{"__CURSOR": "s=1;i=2;b=3", "__REALTIME_TIMESTAMP": "7"}'
    given = [[log_lines_journal.LOST], [line], [line], [], [log_lines_journal.LOST]]
    journal._run = lambda args, fields: iter(given.pop(0))
    with pytest.raises(JournalError):
        journal.last_of(BOOT)
    # The same one, moved from the memory to the disk.
    assert journal.is_first(Place("s=8;i=9;b=3", 7), UNITS, "3")
    assert not journal.is_first(Place("s=1;i=2;b=4", 7), UNITS, "3")
    assert not journal.is_first(Place("s=1;i=2;b=3", 7), UNITS, "3")
    assert not journal.is_first(Place("s=1;i=2;b=3", 7), UNITS, "3")
    # Its own is not one of those after it, and no more than asked.
    place = Place("s=1;i=2;b=3", 7)
    given[:] = [[line, line.replace(b"i=2;b=3", b"i=3;b=4")] * 2]
    (entry,) = journal.passed(place, UNITS, 1, "3")
    assert entry.t == 7 and entry.number() == ("1", 3)
    given[:] = [[line, log_lines_journal.LOST]]
    assert journal.passed(place, UNITS, 1, "3") == []


def test_what_was_read_of_one_microsecond():
    """The place's own is one of them, also for a place read from the disk."""
    after = read_entry(line(__MONOTONIC_TIMESTAMP="7", _BOOT_ID=BOOT), BOOT)
    assert Place("mine", 5, BOOT, 7).then(after).same == {"mine", after.cursor}
    assert Place("mine", 5, BOOT, 6).then(after).same == {after.cursor}


def test_a_journal_that_breaks_at_a_place():
    journal = Journal(lambda: True)
    assert not journal.is_first(Place("s=1;i=2;b=3", 7), UNITS, "3")


def test_what_is_too_long_in_a_journal_that_breaks():
    journal = Journal(lambda: True)
    assert journal.passed(Place(None, 7), UNITS, 1, "3") == []


def test_from_when_to_when():
    """Two of one boot are each told by the clock of the other too."""
    first, later = Moment(900_000_000, "a", 1_000_000), Moment(
        5_000_000, "a", 3_000_000
    )
    assert span(first, later) == (3_000_000, 902_000_000)
    assert span(first, later._replace(boot="b")) == (5_000_000, 900_000_000)
    assert span(first) == (900_000_000, 900_000_000)


# --- The files of the journal -----------------------------------------------------

HEADER = """File path: /var/log/journal/ab/system.journal
File ID: {id}
Machine ID: ab
Boot ID: {boot}
Sequential number ID: {count}
State: ONLINE
Head sequential number: {head}
Tail sequential number: {tail}
Head realtime timestamp: {date}
Tail realtime timestamp: Sat 2026-12-19 09:00:01 UTC (64658b8d7f0c1)

"""
FIRST = {"id": "01", "boot": BOOT, "count": "0c", "head": "5 (5)", "tail": "9 (9)"}
DATE = "Sat 2026-12-19 09:00:00 UTC"


def files_of(tmp_path, journalctl, *headers):
    text = "".join(HEADER.format(**{**FIRST, "date": DATE, **h}) for h in headers)
    asked = journalctl(printing(tmp_path, text))
    files = Journal(lambda: False).files()
    assert asked.read_text().split()[-1] == "--header"
    return files


@pytest.mark.parametrize(
    "said, wanted",
    [
        ({}, {}),
        ({"date": f"{DATE} (64658b8d7f0c1)"}, {"head_t": 0x64658B8D7F0C1}),
        ({"date": "n/a (0)"}, {"head_t": None}),
        ({"date": "Thu 1970-01-01 00:00:00"}, {"head_t": 1_000_000}),
        ({"date": "somewhen"}, {"head_t": None}),
        ({"head": "1 (1)"}, {"head": None}),
        ({"id": "0c"}, {"head": None, "id": "0c"}),
        ({"head": "0 (0)"}, {"head": 10}),
        ({"head": "5", "tail": "9"}, {}),
    ],
)
def test_a_file_of_the_journal(tmp_path, journalctl, said, wanted):
    t = 1_797_670_801_000_000
    file = File("/var/log/journal/ab", "system", "0c", 5, 9, t, "01")
    assert files_of(tmp_path, journalctl, said) == [file._replace(**wanted)]


def test_the_files_of_the_journal(tmp_path, journalctl):
    files = files_of(tmp_path, journalctl, {}, {"head": "none"}, {"count": ""}, {})
    assert len(files) == 2
    path = {"file path": "/a/b/user-1000@0c-1-2.journal", "sequential number id": "1"}
    path["file id"] = "2"
    ends = {f"{end} sequential number": "3 (3)" for end in ("head", "tail")}
    assert read_file({**path, **ends})[:2] == ("/a/b", "user-1000")
    assert read_file({**path, **ends, "file path": "odd"}) is None
    assert read_file({**path, **ends, "file id": ""}) is None
    assert read_file({}) is None


def test_headers_too_long_are_not_read(tmp_path, journalctl, monkeypatch):
    monkeypatch.setattr(log_lines_journal, "ENTRY_MAX_BYTES", 200)
    assert len(files_of(tmp_path, journalctl, {"date": "x" * 200_000})) == 1
