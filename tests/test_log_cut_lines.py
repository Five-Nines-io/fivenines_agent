"""A line that the journal holds in several entries is read whole before it is
masked, in all that sends a part of it: a capture, the samples of the errors
counted and the tail of a service that failed."""

import json
import random
import tracemalloc
from types import SimpleNamespace

import pytest

from fivenines_agent import journal_policy, log_signals, logs, systemd
from fivenines_agent.log_lines_mask import Following
from fivenines_agent.logs import CutLines, KeyLines, fingerprint, journal_source
from tests.fake_journalctl import FakeJournalctl

UNIT = "a.service"
# Made up, put together here.
FIRST, WORD, LAST = "Hj5" + "nPq8", "Qz7" + "vLm2", "Xw9" + "tRk4"
FILL = "the request was read and passed on "
NAMED = "pass" + "word="


def old(text, goes_on):
    """Of a journald that says nothing of a cut, at 2,048 bytes."""
    return {"_TRANSPORT": "stdout", "MESSAGE": text}


def marked(text, goes_on):
    more = {"_LINE_BREAK": "line-max"} if goes_on else {}
    return {"_TRANSPORT": "stdout", "_STREAM_ID": "5" * 32, "MESSAGE": text, **more}


def forked(text, goes_on):
    """Another process of the program writes on with the line."""
    more = {"_LINE_BREAK": "pid-change"} if goes_on else {"_PID": "70"}
    return {"_TRANSPORT": "stdout", "_STREAM_ID": "5" * 32, "MESSAGE": text, **more}


def contained(text, goes_on):
    more = {"CONTAINER_PARTIAL_MESSAGE": "true"} if goes_on else {}
    return {"_PID": "9", "CONTAINER_ID": "c" * 12, "MESSAGE": text, **more}


CUTS = [old, marked, forked, contained]


def journal(*written):
    fields = {"_PID": "7", "PRIORITY": "3", "_UID": "1000", "_SYSTEMD_UNIT": UNIT}
    return [
        {**fields, "__REALTIME_TIMESTAMP": "1000000", "__CURSOR": f"c{n}", **entry}
        for n, entry in enumerate(written)
    ]


def capture(monkeypatch, entries):
    monkeypatch.setattr(logs, "_journalctl", FakeJournalctl(entries))
    digest = logs.build_capture_bundle({"unit": UNIT, "capture_id": "c"})["digest"]
    shown = [(group["fp"], group["excerpt"]) for group in digest["fingerprints"]]
    # One without its text is not in a capture.
    without = sum(entry["MESSAGE"] is None for entry in entries)
    return digest["counts"]["error"] + without, shown


def signals(monkeypatch, entries):
    def run(args, deadline):
        asked = [arg[16:] for arg in args if arg.startswith("--output-fields=")]
        for entry in entries:
            shown = {k for k in entry if k in asked[0].split(",") or k[:2] == "__"}
            yield json.dumps({key: entry[key] for key in shown}).encode()

    monkeypatch.setattr(log_signals, "_run", run)
    report = log_signals.collect_log_signals([UNIT], _now=lambda: 2)["units"][UNIT]
    shown = [(group["fp"], group["sample"]) for group in report["fingerprints"]]
    return report["error_rate"], shown


def tail(monkeypatch, entries):
    given = "\n".join(map(json.dumps, entries))
    monkeypatch.setattr(systemd, "_run_journalctl", lambda *a, **k: (given, None))
    shown = systemd.SystemdCollector()._journal_tail(UNIT)
    texts = [entry["MESSAGE"] for entry in entries if entry["MESSAGE"]]
    assert len(shown) == len(texts)
    return len(entries), [*zip(map(fingerprint, texts), shown)]


@pytest.fixture(params=[capture, signals, tail], ids=lambda reader: reader.__name__)
def read(request, monkeypatch):
    """What one of the three sends: how many errors, and {fingerprint: text}."""
    monkeypatch.setattr(journal_policy, "unit_allowed", lambda unit: True)

    def read(*written):
        count, shown = request.param(monkeypatch, journal(*written))
        assert count == len(written)
        assert len(dict(shown)) == len(shown)
        return dict(shown)

    return read


def _whole_lines():
    """Lines each holding one value, which has no character of the rest."""
    value = "Zj7" + "Xq4 j9" + "Zz2 X5" + "qj8"
    rest, key = "the order was read, ", "pass" + "word"
    for start in (" ", "!", ", ", ". ", "- ", "\\n"):
        for label in (key + "=", "PG" + key.upper() + ": ", ":token => "):
            yield f'{rest}{label}"{start}{value}" was given'
        member = json.dumps({"n": "on", key: start + value, "user": "ann"})
        yield rest + json.dumps({"msg": member})
        yield rest + json.dumps({"msg": f"{key}='{start}{value}' on"})
    lines = [("Zj7Xq4j9" * 9)[at:][:64] for at in range(3)] + ["Zj7XqjX9" + "qj8="]
    for end in ("\\n", "\\r\\n"):
        yield rest + '"' + end.join(lines) + '" done'


@pytest.mark.parametrize("line", _whole_lines(), ids=lambda line: len(line))
def test_a_value_is_masked_wherever_the_line_is_cut(line):
    """In both parts, as CutLines reads them and as log_lines.py does."""
    first = min(map(line.find, "ZXj"))
    for at in range(first - 12, len(line)):
        parts = line[:at].strip(), line[at:].strip()
        followed, following, shown = CutLines(), Following(), []
        for part, goes in zip(parts, (True, False)):
            spans = followed.hidden(marked(part, goes), part)
            shown.append(logs.redact_excerpt(part, 500, spans))
            entry = SimpleNamespace(stream="1", source="1", text=part, broken=goes)
            shown.append(following.read(entry).masked(500)[0])
        assert not {*"ZXqj7498"} & {*"".join(shown).replace("PASSWORD", "")}


def up_to(size, end, start=""):
    """A text of *size* characters that ends with *end*."""
    return start + (FILL * size)[: size - len(start) - len(end)] + end


@pytest.mark.parametrize("at", range(1, len(WORD)))
@pytest.mark.parametrize("cut", CUTS)
def test_a_password_across_a_cut(read, cut, at):
    """And one at each end of the line."""
    first = up_to(2048, f" {NAMED}{WORD[:at]}", f"{NAMED}{FIRST} ")
    last = f"{WORD[at:]} was given, {NAMED}{LAST}"
    shown = read(cut(first, True), cut(last, False))
    assert shown[fingerprint(first)].startswith(f"{NAMED}[REDACTED] {FILL}")
    assert shown[fingerprint(last)] == f"[REDACTED] was given, {NAMED}[REDACTED]"


@pytest.mark.parametrize("cut", CUTS)
def test_a_value_opened_at_the_start_of_the_line(read, cut):
    """Of several words: it ends with its quote, in the last part."""
    first = up_to(2048, "on", '{"' + "pass" + 'word": "')
    last = f'{FIRST} {WORD}", "user": "ann"}}'
    shown = read(cut(first, True), cut(last, False))
    assert shown[fingerprint(last)] == '[REDACTED], "user": "ann"}'
    assert "request" not in shown[fingerprint(first)]


@pytest.mark.parametrize("cut", [marked, contained])
def test_a_part_whose_text_is_not_given(read, cut):
    """journalctl gives none of over 4,096 bytes: what goes on with it is masked
    whole, and what comes after the line is not."""
    last, after = f"{WORD} was given", "ready to serve"
    shown = read(cut(None, True), cut(last, False), cut(after, False))
    assert shown == {fingerprint(last): "[REDACTED]", fingerprint(after): after}


@pytest.mark.parametrize("cut", [marked, contained])
def test_a_line_in_three_parts(read, cut):
    """The one in the middle is short, or has no text."""
    parts = up_to(600, f" {NAMED}{WORD[:2]}"), WORD[2:4], f"{WORD[4:]} was given"
    shown = read(*(cut(part, part is not parts[2]) for part in parts))
    assert shown[fingerprint(parts[1])] == "[REDACTED]"
    assert shown[fingerprint(parts[2])] == "[REDACTED] was given"
    shown = read(cut(parts[0], True), cut(None, True), cut(parts[2], False))
    assert shown[fingerprint(parts[2])] == "[REDACTED]"
    # Its end has no text: the next line is another one.
    shown = read(cut(parts[0], True), cut(None, False), cut(parts[2], False))
    assert shown[fingerprint(parts[2])] == parts[2]


def test_the_lines_of_two_programs_between_each_other(read):
    first, last = up_to(600, f" {NAMED}{WORD[:3]}"), f"{WORD[3:]} was given"
    other = {"_PID": "8", "_TRANSPORT": "journal", "MESSAGE": "ready to serve"}
    shown = read(marked(first, True), other, marked(last, False))
    assert shown[fingerprint(last)] == "[REDACTED] was given"
    assert shown[fingerprint("ready to serve")] == "ready to serve"


def test_the_end_of_a_part_is_masked(read):
    """A word that is cut may be a secret that only its other half tells."""
    first = up_to(300, " " + WORD)
    (shown,) = read(marked(first, True)).values()
    assert WORD not in shown and shown.startswith(FILL)
    assert read(marked(first, False)) == {fingerprint(first): first}


@pytest.mark.parametrize("size", [3000, 4000])
def test_a_line_longer_than_what_is_kept(read, size):
    """Past SEAM_KEPT characters nobody sees where a value was opened: the part
    that goes past them is masked whole, and so is the next one."""
    names = ("one", "two", "three")
    parts = [f"{name} {WORD} {FILL * 120}"[:size] for name in names]
    parts[0] = f'one {{"{NAMED[:-1]}": "{WORD} {FILL * 120}'[:size]
    parts += [f'to {WORD}"}} was given', "ready"]
    last = len(names)
    shown = read(*(marked(part, n < last) for n, part in enumerate(parts)))
    assert shown[fingerprint(parts[0])].startswith("one ")
    assert not any(WORD in text or FILL in text for text in shown.values())
    for part in parts[1:-1]:
        assert shown[fingerprint(part)] == "[REDACTED]"
    assert shown[fingerprint("ready")] == "ready"


@pytest.mark.parametrize("reader", [capture, signals])
def test_the_lines_of_a_trace(monkeypatch, reader):
    """Each part keeps its place in the text that they make together."""
    monkeypatch.setattr(journal_policy, "unit_allowed", lambda unit: True)
    start = {"MESSAGE": "Traceback (most recent call last):"}
    parts = f"  at one, {NAMED}'{FIRST}", f"  {WORD}' was given", "ValueError: bad"
    written = [marked(part, n == 0) for n, part in enumerate(parts)]
    count, ((_, shown),) = reader(monkeypatch, journal(start, *written))
    assert count == 1 and WORD not in shown
    assert shown.startswith("Traceback (most recent call last):\n")
    assert shown.endswith(" was given\nValueError: bad")


def test_only_so_many_lines_are_followed(monkeypatch):
    monkeypatch.setattr(logs, "SEAMS_MAX", 2)
    followed = CutLines()
    for stream in "abc":
        followed.hidden({**marked(FILL, True), "_STREAM_ID": stream}, FILL)
    last = [({**marked("x", False), "_STREAM_ID": stream}, "x") for stream in "abc"]
    assert [bool(followed.hidden(*entry)) for entry in last] == [False, True, True]


@pytest.mark.parametrize("reader", [capture, signals])
def test_what_is_not_sent_is_not_read_twice(monkeypatch, reader):
    """The parts of a line are read together for the samples alone."""
    monkeypatch.setattr(journal_policy, "unit_allowed", lambda unit: True)
    asked, real = [], logs.goes_on
    monkeypatch.setattr(logs, "goes_on", lambda *a: asked.append(a) or real(*a))
    parts = [marked(f"{FILL} {NAMED}{WORD}", n % 2 == 0) for n in range(400)]
    count, shown = reader(monkeypatch, journal(*parts))
    assert count == 400 and len(shown) == 1 and len(asked) <= 1


def told(monkeypatch):
    """What left_open and goes_on are asked from now on."""
    asked = []

    def spy(name, real):
        return lambda *args: asked.append((name, args[1])) or real(*args)

    for name in ("left_open", "goes_on"):
        monkeypatch.setattr(logs, name, spy(name, getattr(logs, name)))
    return asked


@pytest.mark.parametrize("reader", [capture, signals])
@pytest.mark.parametrize("size, read", [(700, 1), (200, 3), (12, 4)])
def test_how_many_parts_of_a_trace_are_read(monkeypatch, reader, size, read):
    """Those that its 500 characters show, and never more than PARTS_TOLD."""
    monkeypatch.setattr(journal_policy, "unit_allowed", lambda unit: True)
    start = {"MESSAGE": "Traceback (most recent call last):"}
    parts = [f"  {n:02} {FILL * 30}"[:size] for n in range(48)]  # of one line
    asked = told(monkeypatch)
    written = [marked(part, n < 47) for n, part in enumerate(parts)]
    reader(monkeypatch, journal(start, *written))
    assert [text for name, text in asked if name == "left_open"] == parts[:read]
    assert [text for name, text in asked if name == "goes_on"] == parts[1:read]


@pytest.mark.parametrize("limit, read", [(299, 0), (300, 0), (301, 1), (9000, 1)])
def test_a_part_is_read_from_its_first_character_shown(monkeypatch, limit, read):
    first, second = f"{FILL * 9}"[:300], f"{WORD} was given"
    spans = [(0, 300, (), False), (300, 300 + len(second), (NAMED,), False)]
    asked = told(monkeypatch)
    shown = logs.redact_excerpt(first + second, limit, spans)
    assert len(asked) == read
    assert shown == (first + "[REDACTED] was given")[:limit]


def test_the_parts_past_those_read_are_masked_whole():
    texts = [f"part {n} done. " for n in range(logs.PARTS_TOLD + 3)]
    starts = [sum(map(len, texts[:n])) for n in range(len(texts) + 1)]
    spans = [(*at, ("of before ",), False) for at in zip(starts, starts[1:])]
    shown = logs.redact_excerpt("".join(texts), 500, spans)
    assert shown == "".join(texts[: logs.PARTS_TOLD]) + "[REDACTED]"
    # One that does not show counts for nothing.
    spans.insert(0, (0, 0, ("of before ",), False))
    assert logs.redact_excerpt("".join(texts), 500, spans) == shown


def test_a_part_that_the_rules_hide_is_masked_as_a_whole_text():
    mail = "someone@host.example"
    assert logs.redact_excerpt(mail, 500, [(0, len(mail), (), False)]) != "[REDACTED]"
    assert logs.redact_excerpt(mail, 500, [(0, len(mail), (), True)]) == "[REDACTED]"


def ordinary(rnd):
    """A line in one entry, of each of those who write in the journal."""
    words = " ".join(rnd.choices(FILL.split(), k=rnd.choice([1, 5, 30, 600])))
    text = rnd.choice(
        [
            words,
            f"{NAMED}{WORD} {words}",
            f'{{"{NAMED[:-1]}": "{WORD} {LAST}", "m": "{words}"}}',
            f'{{"{NAMED[:-1]}": "{WORD} {words}',
            "x" * rnd.randrange(1900, 2070),
            "-----BEGIN " + "PRIVATE KEY-----",
            WORD * 9,
            "-----END " + "PRIVATE KEY-----",
        ]
    )
    who = {"_PID": rnd.choice("678"), "_TRANSPORT": "stdout", "_STREAM_ID": "5" * 32}
    by = {"_PID": "9", "_TRANSPORT": rnd.choice(["journal", "syslog", "kernel"])}
    return rnd.choice([who, by, {**by, "CONTAINER_ID": "c1"}]), text


def test_a_line_in_one_entry_is_masked_as_it_is_alone():
    """But for the keys, which go on from one line to the next."""
    rnd, keys, followed = random.Random(1), KeyLines(), CutLines()
    hidden = 0
    for _ in range(3000):
        entry, text = ordinary(rnd)
        spans = keys.hidden(journal_source(entry), text)
        assert followed.hidden(entry, text) == spans
        hidden += bool(spans)
    assert hidden > 100


def test_a_line_in_thousands_of_parts_takes_no_more_than_they_do():
    """All its parts are kept until the capture is put together. A copy of what
    is before each of them took 250 MB here."""
    parts = [forked(f"{n % 10}", True) for n in range(logs.SEAM_KEPT)]
    followed = CutLines()
    tracemalloc.start()
    try:
        kept = [followed.hidden(entry, entry["MESSAGE"]) for entry in parts]
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert peak < 10_000_000
    whole = "".join(entry["MESSAGE"] for entry in parts)
    for n in (0, 1, 4000, len(parts) - 1):
        # What came after a part is not read before it.
        [(start, end, before, is_open)] = kept[n]
        assert (start, end, "".join(before), is_open) == (0, 1, whole[:n], True)
    # One more, and its start is out of sight.
    assert followed.hidden(forked("x", True), "x") == [(0, 1)]
