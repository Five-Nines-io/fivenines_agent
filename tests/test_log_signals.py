"""The errors and warnings of the services, counted by two journalctl.

FakeJournal stands for journalctl: it answers as the real one does to the
arguments that log_signals gives it. The last part runs programs.
"""

import json
import os
import stat
import time

import pytest

from fivenines_agent import journal_policy, log_signals, logs
from fivenines_agent.log_signals import OutOfTime, Unread, collect_log_signals

NOW = 1_000_060.25  # the window begins at 1_000_000
START = 1_000_000
CORE = "fc2e22bc6ee647b6b90729ab34a250b1"
A, B = "a.service", "b.service"


def is_of(entry, unit):
    """What journalctl(1) and its source say of -u."""
    by_root = entry.get("_UID") == "0"
    said = entry.get("UNIT"), entry.get("COREDUMP_UNIT")
    return (
        unit in (entry.get("_SYSTEMD_UNIT"), entry.get("_SYSTEMD_SLICE"))
        or (entry.get("_PID") == "1" and unit in said[:1])
        or (by_root and entry.get("OBJECT_SYSTEMD_UNIT") == unit)
        or (by_root and entry.get("MESSAGE_ID") == CORE and unit in said[1:])
    )


class FakeJournal:
    def __init__(self):
        self.entries = []
        self.runs = []
        self.cuts = {}  # run: how many entries it gives before its time is over
        self.is_broken = lambda args: False
        self.each = lambda run: None

    def write(self, message, priority=3, unit=A, at=None, **fields):
        at = START + 1 + len(self.entries) / 1000 if at is None else at
        entry = {
            "__CURSOR": f"c{len(self.entries)}",
            "__REALTIME_TIMESTAMP": str(round(at * 1_000_000)),
            "PRIORITY": str(priority),
            "MESSAGE": message,
            "_SYSTEMD_UNIT": unit,
            "_PID": "7",
            "_UID": "1000",
            **fields,
        }
        self.entries.append({k: v for k, v in entry.items() if v is not None})

    def run(self, args, deadline):
        run = len(self.runs)
        self.runs.append(args)
        self.each(run)
        cut = self.cuts.get(run)
        if self.is_broken(args):
            raise Unread("journalctl ended with 1")
        said = dict(arg.lstrip("-").split("=", 1) for arg in args if "=" in arg)
        units = [args[at + 1] for at, arg in enumerate(args) if arg == "-u"]
        most = args[args.index("-p") + 1] if "-p" in args else None
        started, given = "cursor" not in said, 0
        for entry in sorted(self.entries, key=lambda e: int(e["__REALTIME_TIMESTAMP"])):
            started = started or entry["__CURSOR"] == said["cursor"]
            at = int(entry["__REALTIME_TIMESTAMP"]) / 1e6
            if not started or at < float(said.get("since", "@0")[1:]):
                continue
            if at > float(said["until"][1:]):
                break
            if most and int(entry.get("PRIORITY", "9")) > int(most):
                continue
            if not any(is_of(entry, unit) for unit in units):
                continue
            if given == cut:
                raise OutOfTime
            given += 1
            asked = said["output-fields"].split(",")
            shown = {k: v for k, v in entry.items() if k in asked or k[:2] == "__"}
            yield json.dumps(shown).encode()
        if given == cut:
            raise OutOfTime

    def units(self, run):
        return [unit for unit in self.runs[run] if unit.endswith(".service")]


@pytest.fixture
def journal(monkeypatch):
    fake = FakeJournal()
    monkeypatch.setattr(log_signals, "_run", fake.run)
    return fake


@pytest.fixture(autouse=True)
def told(monkeypatch):
    lines = []
    monkeypatch.setattr(log_signals, "log", lambda text, level: lines.append(text))
    monkeypatch.setattr(log_signals, "_said", set())
    monkeypatch.setattr(log_signals, "_stuck", None)
    return lines


def collect(units=(A, B), window=60, now=NOW):
    return collect_log_signals(list(units), window, _now=lambda: now)


def figures(report):
    return report["error_rate"], report["warn_rate"]


SILENT = {"error_rate": 0, "warn_rate": 0, "fingerprints": []}

# --- What is counted ---


def test_counts_groups_and_drops_info(journal):
    journal.write("timeout 1s")
    journal.write("timeout 2s")
    journal.write("slow query", 4)
    journal.write("all good", 6)
    out = collect()
    assert figures(out["units"][A]) == (2, 1)
    assert [f["count"] for f in out["units"][A]["fingerprints"]] == [2, 1]
    assert out["units"][A]["fingerprints"][0]["severity"] == "error"
    assert "truncated" not in out and "truncated" not in out["units"][A]


def test_a_sample_is_redacted(journal):
    journal.write("token=" + "sk_live_1" + " boom")
    (fingerprint,) = collect()["units"][A]["fingerprints"]
    assert fingerprint["sample"] == "token=[REDACTED] boom"
    assert set(fingerprint) == {"fp", "count", "severity", "sample"}


def test_the_severity_is_the_worst_one(journal):
    journal.write("db slow shard 1", 4)
    journal.write("db slow shard 2", 3)
    journal.write("db slow shard 3", 4)
    report = collect()["units"][A]
    assert figures(report) == (1, 2)
    (fingerprint,) = report["fingerprints"]
    assert (fingerprint["severity"], fingerprint["count"]) == ("error", 3)


def test_only_the_most_frequent_ones(journal):
    for n in range(30):
        for _ in range(2 if n == 29 else 1):
            journal.write(f"err {chr(65 + n)}")
    report = collect()["units"][A]
    assert len(report["fingerprints"]) == log_signals.TOP_FINGERPRINTS
    assert report["fingerprints"][0]["count"] == 2
    assert figures(report) == (31, 0) and "truncated" not in report


def test_a_line_that_comes_back_is_fingerprinted_once(journal, monkeypatch):
    asked = []
    real = logs.fingerprint
    monkeypatch.setattr(
        log_signals, "fingerprint", lambda text: asked.append(text) or real(text)
    )
    for _ in range(100):
        journal.write("oom killed worker 7")
    journal.write("slow query", 4)
    assert figures(collect()["units"][A]) == (100, 1)
    assert asked == ["oom killed worker 7", "slow query"]


def test_a_silent_service_sends_its_two_zeros(journal):
    journal.write("info alone", 6)
    journal.write("bad", unit=B)
    out = collect((A, B, "c.service"))
    assert list(out["units"]) == [A, B, "c.service"]
    assert out["units"][A] == out["units"]["c.service"] == SILENT
    # Nothing more is asked of them.
    assert journal.units(0) == [A, B, "c.service"] and journal.units(1) == [B]


def test_one_read_when_all_are_silent(journal):
    assert collect()["units"] == {A: SILENT, B: SILENT}
    assert len(journal.runs) == 1


def test_whose_an_entry_is(journal):
    """What `journalctl -u` gives for a service, and nothing else."""
    systemd = {"unit": "init.scope", "_PID": "1", "_UID": "0"}
    journal.write("a: main process exited", 4, **systemd, UNIT=A)
    root = {"unit": "other.service", "_UID": "0"}
    journal.write("a dumped core", 2, **root, MESSAGE_ID=CORE, COREDUMP_UNIT=A)
    journal.write("denied for a", 4, **root, OBJECT_SYSTEMD_UNIT=A)
    journal.write("in the slice", 3, unit=B, _SYSTEMD_SLICE="web.slice")
    # Anybody can write these, a service that is read too.
    mine = {"UNIT": A, "MESSAGE_ID": CORE, "COREDUMP_UNIT": A, "OBJECT_SYSTEMD_UNIT": A}
    journal.write("I say so", 3, unit="user.service", **mine)
    units = collect((A, B, "web.slice", "user.service"))["units"]
    assert figures(units[A]) == (1, 2)
    assert figures(units["user.service"]) == (1, 0)
    assert figures(units[B]) == figures(units["web.slice"]) == (1, 0)


def test_a_field_given_several_times():
    entry = {"_PID": "1", "_UID": "0", "MESSAGE_ID": ["x", CORE], "UNIT": [A, 7]}
    entry["COREDUMP_UNIT"] = [B, None]
    assert log_signals._owners(entry) == {A, B}


def test_text_that_is_none(journal):
    journal.write([104, 105, 255])
    journal.write(["one", "two"])
    journal.write("")
    journal.write(None)
    report = collect()["units"][A]
    assert figures(report) == (1, 0)
    assert report["fingerprints"][0]["sample"] == "hi\ufffd"


def test_the_names_of_the_server(journal):
    """`a` and `a.service` are one service; a name that is none is not read."""
    journal.write("bad")
    out = collect(["a", A, "x y", "a*", 7, "@b.service"])
    assert list(out["units"]) == ["a", A]
    assert out["units"]["a"] == out["units"][A] and figures(out["units"][A]) == (1, 0)
    assert journal.units(0) == [A]


def test_so_many_services_at_most(journal, told):
    most = journal_policy.MAX_FILTER_UNITS
    units = [f"u{n}.service" for n in range(most + 5)]
    assert most == 400
    for _ in range(2):
        assert list(collect(units)["units"]) == units[:most]
    assert told == ["log signals: 405 services asked for, the first 400 are read"]


# --- The window ---


def test_both_reads_have_one_window(journal):
    """The clock is read once: a line written between the two is in none."""
    clock = iter([NOW])
    journal.write("before", at=START - 0.001)
    journal.write("first", at=START)
    journal.write("last", at=NOW)
    journal.each = lambda run: run and journal.write("between the two", at=NOW + 0.001)
    out = collect_log_signals([A], 60, _now=lambda: next(clock))
    assert figures(out["units"][A]) == (2, 0) and out["window_s"] == 60
    for run in journal.runs:
        assert f"--since=@{START}" in run and "--until=@1000060.250000" in run
    assert len(journal.runs) == 2


@pytest.mark.parametrize("window", ["x", True, 0, -5, None])
def test_a_window_that_is_none(journal, window):
    assert collect(window=window)["window_s"] == 60
    assert f"--since=@{START}" in journal.runs[0]


def test_nothing_is_asked(journal):
    empty = {"window_s": 60, "units": {}}
    assert collect_log_signals() == empty
    assert collect_log_signals([A], enabled=False) == empty
    assert collect_log_signals([], posture="digest", redaction={"version": 1}) == empty
    assert journal.runs == []


# --- The first read is cut ---


def test_a_cut_count_covers_whole_seconds(journal):
    for n in range(100):
        journal.write("bad", at=START + n / 10)
    journal.write("info", 6, at=START + 3.3)
    journal.write("bad", unit=B, at=START + 3.99)
    # 46 lines of 4 seconds and 5 tenths, of which the last 5 do not count.
    journal.cuts[0] = 46
    out = collect()
    assert out["truncated"] is True
    assert out["window_s"] == 4 and type(out["window_s"]) is int
    assert figures(out["units"][A]) == (40, 0) and figures(out["units"][B]) == (1, 0)
    # The second read stops there too, and is whole.
    assert "--until=@1000003.999999" in journal.runs[1]
    assert "truncated" not in out["units"][A]


def test_a_cut_window_is_never_longer_than_the_whole_one(journal):
    for n in range(20):
        journal.write("bad", at=START + 59.9 + n / 100)
    journal.cuts[0] = 18
    out = collect()
    assert out["window_s"] == 60 and out["truncated"] is True
    assert figures(out["units"][A]) == (10, 0)


def test_a_clock_set_back_while_the_journal_was_written(journal, monkeypatch):
    """journalctl then gives an older time after a newer one: its line belongs
    to the second being read."""
    times = [START + 1, START + 3, START + 2, START + 3.5, START + 5]
    entries = [
        {"__REALTIME_TIMESTAMP": str(round(at * 1e6)), "PRIORITY": "3"} for at in times
    ]

    def given(*_):
        yield from ({**entry, "_SYSTEMD_UNIT": A} for entry in entries)
        raise OutOfTime

    monkeypatch.setattr(log_signals, "_entries", given)
    services = {A: log_signals._Service()}
    found, seconds = log_signals._count_lines(services, START, NOW)
    assert seconds == 5 and found[A].lines["error"] == 4


@pytest.mark.parametrize("lines", [0, 3])
def test_a_cut_under_a_second_counts_nothing(journal, told, lines):
    for n in range(5):
        journal.write("bad", at=START + n / 10)
    journal.cuts = {0: lines, 1: lines}
    for _ in range(2):
        out = collect()
        assert out == {"window_s": 60, "units": {}, "truncated": True}
    assert told == ["log signals: less than a second was read in time"]


def test_a_read_that_fails_counts_nothing(journal, told):
    """No service, never zeros. The log is told once, until a read works."""
    journal.write("bad")
    journal.is_broken = lambda args: "-p" in args
    for _ in range(2):
        assert collect() == {"window_s": 60, "units": {}}
    assert told == ["log signals: journalctl ended with 1, no service is counted"]
    journal.is_broken = lambda args: False
    assert figures(collect()["units"][A]) == (1, 0)
    journal.is_broken = lambda args: True
    assert collect()["units"] == {} and len(told) == 2


# --- Which count wins ---


def write_traces(journal, count=1):
    """An error whose trace goes on in lines that are info."""
    for n in range(count):
        journal.write("Traceback (most recent call last):")
        journal.write(f'  File "a.py", line {n}', 6)
        journal.write("ValueError: 12", 6)
        journal.write("worker died")
        journal.write("  while it stopped")


def test_traces_are_put_together(journal):
    write_traces(journal)
    report = collect()["units"][A]
    assert figures(report) == (2, 0)
    assert [f["sample"] for f in report["fingerprints"]] == [
        'Traceback (most recent call last):\n  File "a.py", line 0\nValueError: 12',
        "worker died\n  while it stopped",
    ]


def test_an_info_line_that_an_error_goes_on_with(journal):
    journal.write("request 12", 6)
    journal.write("  failed", 3)
    report = collect()["units"][A]
    assert figures(report) == (1, 0)
    assert report["fingerprints"][0]["sample"] == "request 12\n  failed"


def test_a_service_over_its_lines_has_the_count_of_the_first_read(journal, monkeypatch):
    monkeypatch.setattr(log_signals, "SERVICE_LINES", 7)
    write_traces(journal, 3)
    write_traces(journal)
    for n in range(3):
        journal.write("quiet", 4, unit=B)
    units = collect()["units"]
    # Three lines of each of the four traces are errors.
    assert figures(units[A]) == (12, 0) and units[A]["truncated"] is True
    # The second trace is cut after its second line.
    assert [f["count"] for f in units[A]["fingerprints"]] == [1, 1, 1]
    # The others go on without it, whole.
    assert figures(units[B]) == (0, 3) and "truncated" not in units[B]
    assert units[B]["fingerprints"][0]["count"] == 3
    assert journal.units(1) == [A, B] and journal.units(2) == [B]
    assert "--cursor=c7" in journal.runs[2]
    assert not [arg for arg in journal.runs[2] if "--since" in arg]
    assert journal.runs[2][2] == journal.runs[1][2]  # the end of the window


def test_an_entry_of_two_services_is_not_lost_with_one(journal, monkeypatch):
    monkeypatch.setattr(log_signals, "SERVICE_LINES", 2)
    for n in range(4):
        journal.write(f"a {n}", 4)
    journal.entries[2].update(_UID="0", OBJECT_SYSTEMD_UNIT=B)
    units = collect()["units"]
    assert figures(units[A]) == (0, 4) and figures(units[B]) == (0, 1)
    assert "truncated" in units[A] and "truncated" not in units[B]
    assert units[B]["fingerprints"][0]["sample"] == "a 2"


def test_no_time_for_all_the_lines(journal):
    write_traces(journal, 2)
    journal.write("quiet", unit=B)
    journal.cuts[1] = 4
    out = collect((A, B, "c.service"))
    assert "truncated" not in out and out["window_s"] == 60
    assert figures(out["units"][A]) == (6, 0) and out["units"][A]["truncated"] is True
    assert len(out["units"][A]["fingerprints"]) == 2
    b = {"error_rate": 1, "warn_rate": 0, "fingerprints": [], "truncated": True}
    assert out["units"][B] == b
    assert out["units"]["c.service"] == SILENT


def test_a_second_read_that_fails(journal, told):
    journal.write("bad")
    journal.is_broken = lambda args: "-p" not in args
    for _ in range(2):
        report = collect()["units"][A]
        assert figures(report) == (1, 0) and report["truncated"] is True
        assert report["fingerprints"] == []
    assert told == ["log signals: journalctl ended with 1, the counts have no samples"]
    journal.is_broken = lambda args: False
    assert "truncated" not in collect()["units"][A]


def test_what_was_deleted_between_the_two_reads(journal):
    journal.write("bad")
    journal.each = lambda run: run and journal.entries.clear()
    report = collect()["units"][A]
    assert figures(report) == (1, 0) and report["truncated"] is True


# --- The masking ---

BODY = ["".join(chr(65 + (n * k) % 26) for n in range(64)) for k in (3, 5, 7)]
LAST = "aQ9v" + "ZmFr" + "ZQ=="


def key_lines():
    marks = ["-----%s PRIVATE" % word + " KEY-----" for word in ("BEGIN", "END")]
    return [marks[0], *BODY, LAST, marks[1]]


def write_two_services(journal, priorities):
    """The key of one, line by line, between the lines of another, from one
    PID of a container each, which can be the same."""
    for line, priority in zip(key_lines(), priorities):
        journal.write(line, priority)
        journal.write("ready", 4, unit=B)
        journal.write("U2hvcnQ=", 4, unit=B)


def shows_the_key(out):
    text = json.dumps(out)
    return [line for line in [*BODY, LAST] if line in text]


@pytest.mark.parametrize("priorities", [[3] * 6, [6, 6, 6, 6, 3, 3]])
def test_a_key_between_the_lines_of_another_service(journal, priorities):
    """Each service is followed by itself: what the other writes neither ends
    the key nor is taken for it."""
    write_two_services(journal, priorities)
    journal.write(LAST, unit=B)
    units = collect()["units"]
    assert shows_the_key(units[A]) == []
    assert figures(units[A]) == (priorities.count(3), 0)
    samples = [f["sample"] for f in units[B]["fingerprints"]]
    assert samples == ["ready", "U2hvcnQ=", LAST]


@pytest.mark.parametrize("lines", range(1, 7))
def test_a_key_cut_by_the_lines_of_its_service(journal, monkeypatch, lines):
    monkeypatch.setattr(log_signals, "SERVICE_LINES", lines)
    for line in key_lines():
        journal.write(line)
    report = collect()["units"][A]
    assert shows_the_key(report) == [] and figures(report) == (6, 0)


@pytest.mark.parametrize("lines", range(1, 18))
def test_a_key_cut_by_the_time(journal, lines):
    write_two_services(journal, [3] * 6)
    journal.cuts[1] = lines
    report = collect()["units"][A]
    assert shows_the_key(report) == [] and figures(report) == (6, 0)


def test_a_key_goes_on_over_another_journalctl(journal, monkeypatch):
    """The third one begins in the middle of a key, whose start it was told."""
    monkeypatch.setattr(log_signals, "SERVICE_LINES", 6)
    lines = key_lines()
    for line in lines[:-2]:
        journal.write(line)
    for n in range(8):
        journal.write(f"loud {n}", 4, unit=B)
    journal.write(lines[-2])
    units = collect()["units"]
    assert len(journal.runs) == 3 and journal.units(2) == [A]
    assert shows_the_key(units[A]) == [] and "truncated" not in units[A]


# --- What is held, and sent ---


def test_a_service_over_its_bytes_leaves_the_others(journal, monkeypatch):
    monkeypatch.setattr(log_signals, "SERVICE_HELD", 20_000)
    for n in range(20):
        journal.write(f"{chr(65 + n)} " + "long words " * 300)
        journal.write("quiet", unit=B)
    units = collect()["units"]
    assert figures(units[A]) == figures(units[B]) == (20, 0)
    assert units[A]["truncated"] is True and "truncated" not in units[B]
    assert 0 < len(units[A]["fingerprints"]) < 10


def test_info_lines_are_not_held():
    service = log_signals._Service()
    for n in range(100):
        service.read({"PRIORITY": "6", "MESSAGE": f"{n} " + "words " * 500})
    assert service.held < 5000


def test_the_bytes_of_all_have_a_limit(journal, monkeypatch):
    monkeypatch.setattr(log_signals, "HELD_MAX", 20_000)
    for n in range(20):
        journal.write(f"{chr(65 + n)} " + "long words " * 100)
        journal.write(f"{chr(65 + n)} " + "other words " * 100, unit=B)
    units = collect()["units"]
    for unit in (A, B):
        assert figures(units[unit]) == (20, 0) and units[unit]["truncated"] is True
        assert 5 < len(units[unit]["fingerprints"]) < 12


def test_the_samples_have_a_size(journal, monkeypatch):
    """A fingerprint is left out whole. The most frequent one of each service
    stays before the second one of any."""
    monkeypatch.setattr(log_signals, "SAMPLES_MAX_BYTES", 1300)
    made = []
    real = log_signals._sample
    monkeypatch.setattr(log_signals, "_sample", lambda g: made.append(g) or real(g))
    for unit in (A, B):
        for n in range(4):
            for _ in range(4 - n):
                journal.write(f"{chr(65 + n)} " + "words " * 60, unit=unit)
    journal.write("one", unit="c.service")
    units = collect((A, B, "c.service"))["units"]
    assert figures(units[A]) == figures(units[B]) == (10, 0)
    assert [f["count"] for f in units[A]["fingerprints"]] == [4]
    assert [f["count"] for f in units[B]["fingerprints"]] == [4]
    assert units[A]["truncated"] and units[B]["truncated"]
    assert all(f["sample"] for f in units[A]["fingerprints"])
    assert len(units["c.service"]["fingerprints"]) == 1
    assert "truncated" not in units["c.service"]
    assert len(made) == 4  # none is made once there is no room
    sent = [f for unit in units.values() for f in unit["fingerprints"]]
    assert sum(len(json.dumps(f)) for f in sent) <= 1300


def test_400_loud_services_fit(journal):
    units = [f"u{n:03d}.service" for n in range(400)]
    for unit in units:
        for n in range(20):
            journal.write(f"{chr(65 + n)} " + "words " * 90, unit=unit)
    out = collect(units)
    assert len(json.dumps(out)) < log_signals.SAMPLES_MAX_BYTES + 400 * 100
    assert {figures(report) for report in out["units"].values()} == {(20, 0)}
    assert all(report["truncated"] for report in out["units"].values())


def test_the_samples_have_a_time(journal, monkeypatch):
    clock = [0.0]
    real = log_signals._sample

    def slow(group):
        clock[0] += 0.4
        return real(group)

    monkeypatch.setattr(log_signals.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(log_signals, "_sample", slow)
    for n in range(6):
        journal.write(f"err {chr(65 + n)}")
    report = collect()["units"][A]
    assert len(report["fingerprints"]) == 3 and report["truncated"] is True
    assert figures(report) == (6, 0)


def test_no_time_to_end_the_last_line_of_each(journal, monkeypatch):
    clock = [0.0]
    real = log_signals._Service.close

    def slow(service):
        clock[0] += 2
        real(service)

    monkeypatch.setattr(log_signals.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(log_signals._Service, "close", slow)
    journal.write("bad")
    journal.write("bad", unit=B)
    units = collect()["units"]
    assert figures(units[A]) == figures(units[B]) == (1, 0)
    assert units[A]["truncated"] is True and units[B]["truncated"] is True


# --- The machine's own list ---


@pytest.fixture
def allow(tmp_path, monkeypatch):
    monkeypatch.setattr(journal_policy, "config_dir", lambda: str(tmp_path))
    monkeypatch.setattr(journal_policy, "log", lambda *_: None)
    journal_policy.reset_cache()
    yield (tmp_path / journal_policy.ALLOWLIST_FILENAME).write_text
    journal_policy.reset_cache()


def test_the_machine_s_list_comes_before_both_reads(journal, allow):
    allow("a.service\nc.service\n")
    journal.write("bad")
    journal.write("bad", unit=B)
    out = collect((A, B))
    assert out["refused_units"] == [B] and list(out["units"]) == [A]
    assert [journal.units(run) for run in (0, 1)] == [[A], [A]]


def test_a_service_refused_between_the_two_reads(journal, allow, monkeypatch):
    allow("*\n")
    journal.write("bad")
    journal.write("bad", unit=B)
    real = log_signals._read_lines

    def refused_now(*args):
        allow("a.service\n")
        journal_policy.reset_cache()
        return real(*args)

    monkeypatch.setattr(log_signals, "_read_lines", refused_now)
    units = collect()["units"]
    assert journal.units(1) == [A]
    assert units[B]["fingerprints"] == [] and units[B]["truncated"] is True


def test_nothing_is_run_when_all_are_refused(journal, allow):
    allow("")
    assert collect() == {"window_s": 60, "units": {}, "refused_units": [A, B]}
    assert list(log_signals._entries([], [A], "MESSAGE", 0)) == []
    assert journal.runs == []


# --- journalctl itself ---


@pytest.fixture
def program(tmp_path, monkeypatch):
    """Puts a program of ours in place of journalctl."""

    def put(text):
        path = tmp_path / "journalctl"
        path.write_text("#!/bin/sh\n" + text)
        path.chmod(path.stat().st_mode | stat.S_IXUSR)

    monkeypatch.setenv("PATH", f"{tmp_path}:{os.environ['PATH']}")
    return put


def lines(deadline=5, *args):
    return list(log_signals._run(args, time.monotonic() + deadline))


def test_the_lines_of_a_program(program):
    program('echo "$LC_ALL $*"; printf "two\\nthree"')
    asked = b"C --no-pager -q -o json -p 4"
    # A last line without its end was cut.
    assert lines(5, "-p", "4") == [asked, b"two"]


def test_a_line_too_long_is_left_out(program, monkeypatch):
    monkeypatch.setattr(log_signals, "PIECE_BYTES", 16)
    monkeypatch.setattr(log_signals, "LINE_MAX_BYTES", 40)
    program("echo one; printf '%0100d\\n' 7; echo two")
    assert [line for line in lines() if line] == [b"one", b"two"]


def test_a_program_that_fails(program, monkeypatch, tmp_path):
    program("echo one; exit 3")
    with pytest.raises(Unread, match="^journalctl ended with 3$"):
        lines()
    monkeypatch.setenv("PATH", str(tmp_path / "nothing"))
    with pytest.raises(Unread, match="^journalctl: FileNotFoundError$"):
        lines()


@pytest.mark.parametrize(
    "text",
    ["exec sleep 60", "while :; do echo line; done", "exec >&-; exec sleep 60"],
    ids=["silent", "endless", "its output closed"],
)
def test_a_program_that_does_not_end(program, monkeypatch, text):
    monkeypatch.setattr(log_signals, "KILL_WAIT", 0.3)
    children = []
    real = log_signals.subprocess.Popen
    monkeypatch.setattr(
        log_signals.subprocess,
        "Popen",
        lambda *a, **k: children.append(real(*a, **k)) or children[-1],
    )
    program(text)
    before = time.monotonic()
    with pytest.raises(OutOfTime):
        lines(0.3)
    assert time.monotonic() - before < 3
    assert children[0].returncode is not None and log_signals._stuck is None


def test_the_time_of_the_reader_counts(program):
    """Though all the lines came at once."""
    program("printf 'line\\n%.0s' $(seq 200)")
    read = []
    with pytest.raises(OutOfTime):
        for line in log_signals._run([], time.monotonic() + 0.3):
            read.append(line)
            time.sleep(0.02)
    assert len(read) < 50


def test_one_that_is_left_kills_it(program):
    program("while :; do echo line; done")
    reader = log_signals._run([], time.monotonic() + 5)
    assert next(reader) == b"line"
    reader.close()
    assert log_signals._stuck is None


def test_none_is_started_beside_one_that_the_kernel_holds(program, monkeypatch):
    program("exec sleep 60")
    monkeypatch.setattr(log_signals, "KILL_WAIT", 0.05)
    real = log_signals.subprocess.Popen.kill
    monkeypatch.setattr(log_signals.subprocess.Popen, "kill", lambda child: None)
    with pytest.raises(OutOfTime):
        lines(0.05)
    held = log_signals._stuck
    with pytest.raises(Unread, match="an earlier journalctl does not end"):
        lines()
    real(held)
    held.wait(5)
    program("echo one")
    assert lines() == [b"one"] and log_signals._stuck is None


def test_a_journalctl_that_knows_no_fields(program):
    """Before systemd 236."""
    program(
        'case "$*" in *--output-fields*) exit 1;; esac; '
        'echo "no json"; echo "[1]"; echo \'{"MESSAGE": "one"}\''
    )
    entries = log_signals._entries([], [A], "MESSAGE", time.monotonic() + 5)
    assert list(entries) == [{"MESSAGE": "one"}]


def test_a_journalctl_that_fails_is_not_asked_for_ever(program, tmp_path):
    program(f"echo run >> {tmp_path}/runs; exit 1")
    with pytest.raises(Unread):
        list(log_signals._entries([], [A], "MESSAGE", time.monotonic() + 5))
    assert (tmp_path / "runs").read_text() == "run\n" * 2
    program(f"echo run >> {tmp_path}/more; echo '{{\"a\": 1}}'; exit 1")
    with pytest.raises(Unread):
        list(log_signals._entries([], [A], "MESSAGE", time.monotonic() + 5))
    assert (tmp_path / "more").read_text() == "run\n"
