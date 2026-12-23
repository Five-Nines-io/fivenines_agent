"""Tests for the shared parser of the Prometheus text format."""

import math
import tracemalloc

import pytest

from fivenines_agent import exposition
from fivenines_agent.exposition import MAX_LINE_BYTES, iter_samples


def _read(page, wanted=("m", "n"), size=None):
    """The samples of a page (str or bytes), given whole or cut every *size*."""
    if isinstance(page, str):
        page = page.encode("utf-8")
    size = size or max(len(page), 1)
    chunks = [page[i : i + size] for i in range(0, len(page), size)]
    return list(iter_samples(chunks, set(wanted).__contains__))


# --- what a line reads as --------------------------------------------------


@pytest.mark.parametrize(
    "line,labels,value",
    [
        ("m 5", {}, 5.0),
        ("m{} 5", {}, 5.0),
        ("m\t5", {}, 5.0),
        ("  m  5  ", {}, 5.0),
        ('m{a="b"} 5', {"a": "b"}, 5.0),
        ('m{a="b"}5', {"a": "b"}, 5.0),
        ('m {a="b"} 5', {"a": "b"}, 5.0),
        ('m{a="b",c="d",} 5', {"a": "b", "c": "d"}, 5.0),
        ('m{ a = "b" , c = "d" } 5', {"a": "b", "c": "d"}, 5.0),
        ('m{a=""} 5', {"a": ""}, 5.0),
        ('m{a="1",a="2"} 5', {"a": "2"}, 5.0),
        # A timestamp and an exemplar are not the value.
        ("m 5 1620000000000", {}, 5.0),
        ('m{a="b"} 5 1620000000000', {"a": "b"}, 5.0),
        ('m 5 # {trace_id="x"} 0.67', {}, 5.0),
        ("m 5.36870912e+09", {}, 5368709120.0),
        ("m -0.5", {}, -0.5),
        # Prometheus 3 quotes a label name that is not a plain word.
        (r'm{"service.name"="x","a\"b"="y"} 5', {"service.name": "x", 'a"b': "y"}, 5.0),
    ],
)
def test_reads_a_sample(line, labels, value):
    assert _read(line + "\n") == [("m", labels, value)]


@pytest.mark.parametrize(
    "written,read",
    [
        ("/mnt/a}b", "/mnt/a}b"),
        ("/mnt/} 7 x", "/mnt/} 7 x"),
        ('/mnt/{a="b"} 7', None),  # an unescaped quote: not a value
        (r"/mnt/{a=\"b\"} 7", '/mnt/{a="b"} 7'),
        (r"C:\\data\\", "C:\\data\\"),
        (r"/mnt/a\\x2db", r"/mnt/a\x2db"),
        (r"two\nlines", "two\nlines"),
        # The backslash is escaped, the n is a letter.
        (r"C:\\new", r"C:\new"),
        # Not one of the format's escapes: left as written.
        (r"a\tb\}", r"a\tb\}"),
        ("a,b=c # d", "a,b=c # d"),
        ("\u00e9\u2028\x85", "\u00e9\u2028\x85"),
        ("\x00\x0b\x0c\x1c\r\t", "\x00\x0b\x0c\x1c\r\t"),
    ],
)
def test_label_value_is_what_the_exporter_meant(written, read):
    page = 'm{mountpoint="%s",fstype="ext4"} 5\nn 1\n' % written
    labels = {"mountpoint": read, "fstype": "ext4"}
    first = ("m", labels, 5.0) if read is not None else ("m", None, None)
    assert _read(page) == [first, ("n", {}, 1.0)]


def test_non_finite_values_are_left_to_the_caller():
    values = [value for _, _, value in _read("m NaN\nm +Inf\nm -Inf\nm 1e999\n")]
    assert math.isnan(values[0])
    assert values[1:] == [math.inf, -math.inf, math.inf]


@pytest.mark.parametrize(
    "line",
    [
        "m",
        "m\r",
        "m ",
        "m{",
        "m{}",
        'm{a="b"}',
        'm{a="b" 5',
        'm{a="b} 5',
        'm{a="b\\"} 5',
        "m{a=b} 5",
        'm{a="b" junk} 5',
        'm{service.name="b"} 5',
        "m{unclosed 5",
        "m abc",
        "m 1_000",
        'm{a="b"} 0x10',
        "m \u0665",
        # An unescaped quote in a value is not the start of another label.
        'm{a="/x"b="/y"} 5',
        'm{a="b",,c="d"} 5',
        'm{,a="b"} 5',
        "m{,} 5",
        # float() would drop these around the number.
        "m\r5",
        "m \x0b5",
        "m 5\x0c",
        'm{a="b"}\x1c5',
    ],
)
def test_unreadable_line_of_a_wanted_name_is_told_never_guessed(line):
    assert _read(line + "\nn 1\n") == [("m", None, None), ("n", {}, 1.0)]


@pytest.mark.parametrize(
    "line",
    [
        *("", "   ", "\t", " \r", "# HELP m 5", "  # TYPE m gauge", "other 5"),
        # A metric name that is not a plain word.
        '{"m",a="b"} 5',
    ],
)
def test_other_lines_yield_nothing(line):
    assert _read(line + "\nn 1\n") == [("n", {}, 1.0)]


def test_lines_end_at_newline_alone():
    # splitlines() would end the comment at each of these and read a sample.
    page = "# HELP m a\x0bm 1\x0cm 2\u2028m 3\x85m 4\rm 5\nm 6\n"
    assert _read(page) == [("m", {}, 6.0)]


def test_crlf_page_reads_like_an_lf_one():
    page = '# TYPE m gauge\nm 1\n\nm{a="b"} 2\nn{} 3 1620000000000\n'
    assert _read(page.replace("\n", "\r\n")) == _read(page)
    assert len(_read(page)) == 3


def test_invalid_utf8_is_replaced():
    assert _read(b'm{a="\xff\xc3"} 5\n') == [("m", {"a": "\ufffd\ufffd"}, 5.0)]


# --- the page as a stream --------------------------------------------------


def test_chunks_may_be_cut_anywhere():
    page = '# HELP m \u00e9\nm{a="\u00e9\\"}\\n"} 1\r\n\nn 2\nother{x="y"} 3\nm 4'
    whole = _read(page)
    assert whole == [("m", {"a": '\u00e9"}\n'}, 1.0), ("n", {}, 2.0), ("m", {}, 4.0)]
    for size in range(1, len(page) + 1):
        assert _read(page, size=size) == whole
    assert list(iter_samples([], lambda name: True)) == []
    assert list(iter_samples([b"", b"m 1", b"", b"\n"], {"m"}.__contains__)) == [
        ("m", {}, 1.0)
    ]


def test_page_cut_in_the_middle_of_a_line():
    page = 'm{a="b"} 12\n'
    # Inside the labels, or before the value: unreadable, never a number.
    for end in range(len("m{"), len('m{a="b"} ') + 1):
        assert _read("n 1\n" + page[:end]) == [("n", {}, 1.0), ("m", None, None)]
    # A last line without its newline is read as it stands.
    assert _read(page.rstrip("\n")) == [("m", {"a": "b"}, 12.0)]


def test_samples_come_as_the_page_does():
    def chunks():
        yield b"m 1\nm 2"
        raise OSError("connection reset")

    samples = iter_samples(chunks(), {"m"}.__contains__)
    assert next(samples) == ("m", {}, 1.0)
    with pytest.raises(OSError):
        next(samples)


@pytest.mark.parametrize("size", [1, 1000, 64 * 1024, None])
def test_line_limit_does_not_depend_on_the_chunks(size):
    def line(length):
        # Cut one byte short, the longer one would read as 5.
        return b'm{a="' + b"x" * (length - 10) + b'"} 55'

    longest, too_long = line(MAX_LINE_BYTES), line(MAX_LINE_BYTES + 1)
    assert (len(longest), len(too_long)) == (MAX_LINE_BYTES, MAX_LINE_BYTES + 1)
    for end in (b"\n", b"\r\n"):
        page = longest + end + too_long + end + b"n 1" + end + too_long
        samples = _read(page, size=size)
        assert [(name, labels is None, value) for name, labels, value in samples] == [
            ("m", False, 55.0),
            ("m", True, None),
            ("n", False, 1.0),
            ("m", True, None),
        ]
    # A carriage return where the line is cut does not make it a whole one.
    cut = b"m" + b" " * (MAX_LINE_BYTES - 2) + b"5\r5\r5\n"
    assert _read(cut, size=size) == [("m", None, None)]


@pytest.mark.parametrize("size", [1, 1000, 64 * 1024, None])
def test_blanks_before_a_line_hide_neither_its_name_nor_a_cut(size):
    blanks = b" \t" * MAX_LINE_BYTES
    longest = b"m" + b" " * (MAX_LINE_BYTES - 3) + b"55"
    page = b"m 1\n" + blanks + b"m 42\n" + blanks + longest + b"\n"
    page += b" m" + b" " * (MAX_LINE_BYTES - 2) + b"55\n" + blanks + b"\nn 1\n"
    assert _read(page, size=size) == [
        ("m", {}, 1.0),
        ("m", {}, 42.0),
        ("m", {}, 55.0),
        ("m", None, None),
        ("n", {}, 1.0),
    ]


def test_line_of_several_megabytes_is_not_held():
    chunk = b"x" * (64 * 1024)

    def chunks():
        yield b'm 1\nm{a="'
        for _ in range(64):
            yield chunk
        yield b'"} 2\n# HELP '
        for _ in range(64):
            yield chunk
        yield b"\nm 3\n"

    tracemalloc.start()
    try:
        samples = list(iter_samples(chunks(), {"m"}.__contains__))
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert samples == [("m", {}, 1.0), ("m", None, None), ("m", {}, 3.0)]
    assert peak < 1024 * 1024


# --- the name first --------------------------------------------------------


def test_labels_of_an_unwanted_name_are_never_read(monkeypatch):
    read = []
    real = exposition._read_sample
    monkeypatch.setattr(
        exposition, "_read_sample", lambda *a: read.append(a[0]) or real(*a)
    )
    assert _read('other{a="b"} 1\nm{a="b"} 2\nmm 3\n') == [("m", {"a": "b"}, 2.0)]
    assert read == [b'm{a="b"} 2']


def test_wanted_is_asked_once_per_run_of_a_name():
    asked = []

    def wanted(name):
        asked.append(name)
        return name == "m"

    page = b'# HELP x\nm 1\n\r\n  # TYPE x\nm{a="b"} 2\nn 3\nn 4\nm 5\n\xff 1\n'
    assert len(list(iter_samples([page], wanted))) == 3
    assert asked == ["m", "n", "m", "\ufffd"]


def test_a_caller_can_keep_a_family_whole_or_not_at_all():
    # What a collector that sends families needs: their samples counted, their
    # labels as they came, and a line that was lost known.
    page = (
        'full{a="1"} 1\nfull{a="2"} 2\n'
        'capped{a="1"} 1\ncapped{a="2"} 2\ncapped{a="3"} 3\n'
        'lost{a="1"} 1\nlost{a="2} 2\n'
    )
    families, dropped = {}, set()
    for name, labels, value in _read(page, wanted=("full", "capped", "lost")):
        rows = families.setdefault(name, [])
        if labels is None or len(rows) == 2:
            dropped.add(name)
        rows.append((labels, value))
    whole = {name: rows for name, rows in families.items() if name not in dropped}
    assert whole == {"full": [({"a": "1"}, 1.0), ({"a": "2"}, 2.0)]}
    assert dropped == {"capped", "lost"}
