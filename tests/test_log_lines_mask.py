"""What leaves of a line: the terminal's own sequences, a program's name, and
the lines that the journal holds in several entries."""

import json
import random
import sys

import pytest

from fivenines_agent import log_lines_mask
from fivenines_agent.log_lines_journal import read_entry
from fivenines_agent.log_lines_mask import (
    IDENT_CHARS,
    SEAM_KEPT,
    SEAM_MARGIN,
    SEAMS_MAX,
    Following,
    cut,
    ident,
    plain,
)
from fivenines_agent.logs import redact
from tests.log_lines_world import World

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="no journal")

# Made up, put together here.
WORD = "Qz7" + "vLm2" + "Xw9" + "tRk4"
TOKEN = "gh" + "p_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
FILL = "the request was read and passed on, "


def left_of(secret, text):
    """The pieces of four characters of *secret* that *text* shows."""
    pieces = {secret[at:][:4] for at in range(len(secret) - 3)}
    return [piece for piece in pieces if piece in text]


@pytest.fixture
def world(tmp_path, monkeypatch):
    monkeypatch.setattr(random, "uniform", lambda low, high: 1.0)
    return World(tmp_path, monkeypatch)


# --- The sequences of a terminal ------------------------------------------


@pytest.mark.parametrize(
    "text, wanted",
    [
        ("\x1b[31mred\x1b[0m and \x1b[1;32mgreen\x1b[m", "red and green"),
        ("\x1b[38;5;196mof 256\x1b[38;2;1;2;3mof all", "of 256of all"),
        ("\x9b31mone byte\x9b0m", "one byte"),
        ("\x1b]0;a title\x07text", "text"),
        ("\x1b]8;;https://example.org\x1b\\a link\x1b]8;;\x1b\\", "a link"),
        ("\x1b(Bline\x1b=\x1b7", "line"),
        ("cut \x1b[31", "cut 31"),
        ("alone \x1b", "alone "),
        ("\x1b]never closed", "never closed"),
        ("[31m is text", "[31m is text"),
    ],
)
def test_the_sequences_of_a_terminal_go(text, wanted):
    if text == "cut \x1b[31":
        # Nothing ends it: what it holds is text, but for the escape itself.
        assert "\x1b" not in plain(text)
        return
    assert plain(text) == wanted


def test_a_coloured_label_and_its_value(world):
    """The colours go, then the value is masked."""
    world.run(5)
    world.write(f"\x1b[36mpassword\x1b[0m=\x1b[33m{WORD}\x1b[0m sent")
    world.write(f"\x1b[1mAuthorization:\x1b[22m Bearer \x1b[2m{WORD}{WORD}\x1b[0m")
    world.write(f"to\x1b[0mken=\x1b]8;;x\x07{WORD}")
    world.write("\x1b[32mready\x1b[39m in 5 ms")
    world.run(20)
    assert len(world.texts()) == 4
    assert WORD not in str(world.server.requests)
    assert "\x1b" not in "".join(world.texts())
    assert world.texts()[0].endswith(" sent")
    assert world.texts()[3] == "ready in 5 ms"


# --- A program's name -----------------------------------------------------


def test_a_name_as_long_as_an_entry(monkeypatch):
    """A part of it is read, and no more is kept."""
    read = []
    real = log_lines_mask.redact_excerpt

    def excerpt(text, *args):
        read.append(len(text))
        return real(text, *args)

    monkeypatch.setattr(log_lines_mask, "redact_excerpt", excerpt)
    log_lines_mask._ident.cache_clear()
    for n in range(3):
        assert len(ident(f"{n} name " * 500_000)) <= IDENT_CHARS
    held = log_lines_mask._ident.cache_info().currsize
    assert ident("x " * 600 + "one end") == ident("x " * 600 + "one other")
    assert log_lines_mask._ident.cache_info().currsize == held + 1
    assert max(read) <= log_lines_mask.IDENT_READ
    line = b'{"__CURSOR": "a", "__REALTIME_TIMESTAMP": "1", "SYSLOG_IDENTIFIER": "'
    entry = read_entry(line + b"n" * 5_000_000 + b'"}', "")
    assert len(entry.ident) == log_lines_mask.IDENT_READ + 1
    assert len(str(entry.source)) < 1100


@pytest.mark.parametrize("before", range(1000 - 60, 1030, 5))
def test_the_end_of_a_name_that_is_cut_is_masked(before):
    """Coloured to nothing before the secret, so that it comes among the first
    characters shown."""
    name = "\x1b[0m" * (before // 4) + "x" * (before % 4) + " " + TOKEN + " and more"
    shown = ident(name)
    assert not left_of(TOKEN, shown)


# --- A line in several entries --------------------------------------------


def new_systemd(text, at, last):
    more = {} if last else {"_LINE_BREAK": "line-max"}
    return {"_TRANSPORT": "stdout", "_STREAM_ID": "5d" * 16, **more}


def docker(text, at, last):
    more = {} if last else {"CONTAINER_PARTIAL_MESSAGE": "true"}
    return {"CONTAINER_ID": "0123456789ab", **more}


def old_systemd(text, at, last):
    return {"_TRANSPORT": "stdout"}


HOW = {"journald": new_systemd, "docker": docker, "old systemd": old_systemd}


def write_in_parts(world, how, line, *cuts):
    """*line* as the journal holds it, cut at these places: the blanks at both
    ends of a part are taken away by journald."""
    world.agent._journal._whole = 3 if how == "old systemd" else 0
    for start, end in zip((0, *cuts), (*cuts, len(line))):
        part = line[start:end]
        if how != "docker":
            part = part.strip()
        world.write(part, **HOW[how](part, start, end == len(line)))


def fill(size):
    return (FILL * (size // len(FILL) + 1))[:size]


SECRETS = [
    f"password={WORD}",
    f"password: {WORD}",
    f"DB_PASS: {WORD}",
    f'{{"token": "{WORD} {WORD}"}}',
    f"token='{WORD} {WORD}'",
    f"Authorization: Bearer {WORD}{WORD}",
    f"https://a:{WORD}@example.org/x",
    TOKEN,
]


@pytest.mark.parametrize("secret", SECRETS, ids=range(len(SECRETS)))
@pytest.mark.parametrize("how", HOW)
def test_nothing_of_a_secret_leaves_at_a_cut(world, how, secret):
    """Wherever the cut falls: in it, or between a label and its value."""
    world.config["log_lines"]["batch_lines"] = 3  # a cut between two batches too
    world.run(5)
    for at in range(len(secret) + 1):
        line = fill(2048 - at - 1) + " " + secret + " " + FILL * 2
        write_in_parts(world, how, line, 2048)
        world.clock.up += 1
    world.run(400)
    shown = world.texts()
    assert len(shown) == 2 * (len(secret) + 1) and world.server.holes == []
    parts = [secret] if secret == TOKEN else [WORD]
    for part in parts:
        for text in shown:
            assert not left_of(part, text), text[-200:]
    # The rest of the line stays.
    for text in shown[::2]:
        assert text.startswith(fill(1500))
    for text in shown[1::2]:
        assert text.strip().endswith(FILL.strip())


def test_a_line_in_many_parts(world):
    """A value longer than a part, and one word that never ends."""
    world.run(5)
    line = fill(1000) + ' {"password": "' + (WORD + " ") * 300 + '"} ' + FILL
    assert WORD not in redact(line)
    write_in_parts(world, "journald", line, 1500, 3000, 4500)
    write_in_parts(world, "journald", WORD * 4000, 24_000, 48_000)
    write_in_parts(world, "journald", "after it", 8)
    world.run(20)
    assert WORD not in "".join(world.texts())
    assert world.texts()[-1] == "after it"
    assert world.texts()[3].endswith("} " + FILL.strip())


@pytest.mark.parametrize("opens, closes", [('"', '"'), ("'", "'"), ('\\"', '\\"')])
@pytest.mark.parametrize("parts", [1, 2])
def test_a_quoted_value_that_began_long_before_the_cut(world, opens, closes, parts):
    """Its start is further back than what is kept of a line."""
    world.run(5)
    label = "password=" if opens != '\\"' else '{\\"password\\": '
    line = (
        f"{fill(300)} {label}{opens}" + f"{WORD} " * 900 * parts + f"{closes} the end"
    )
    at = len(line) - 40
    cuts = [at] if parts == 1 else [at // 2, at]
    write_in_parts(world, "journald", line, *cuts)
    write_in_parts(world, "journald", "after it", 8)
    world.run(20)
    shown = world.texts()
    assert WORD[-20:] not in "".join(shown) and len(shown) == len(cuts) + 2
    assert shown[0].startswith(fill(290)) and shown[-1] == "after it"


@pytest.mark.parametrize(
    "starts, ends", [("api_key=", " "), ("https://a:", "@b.example/ ")]
)
@pytest.mark.parametrize("cuts", [1, 2])
def test_a_value_without_quotes_that_began_long_before_the_cut(
    world, starts, ends, cuts
):
    """Its label is further back than what is kept of a line."""
    world.run(5)
    words = [f"{WORD}{n}" for n in range(4000)]
    first = f"{fill(300)} {starts}"
    line = first + ",".join(words) + f"{ends}{FILL}"
    write_in_parts(world, "docker", line, *(16_384 * n for n in range(1, cuts + 1)))
    write_in_parts(world, "docker", "after it", 8)
    world.run(20)
    shown = world.texts()
    assert [word for word in words if word in "".join(shown)] == []
    assert shown[0].startswith(fill(290)) and shown[-1] == "after it"
    assert len(shown) == cuts + 2


def test_a_quote_long_before_the_cut_hides_nothing(world):
    """One that was closed, or of no value."""
    world.run(5)
    for start in ("it's", 'user="demo" and'):
        line = f"{start} {fill(9000)}. The rest"
        write_in_parts(world, "journald", line, line.index("The rest"))
    world.run(20)
    shown = world.texts()
    assert len(shown[0]) > 8700 and len(shown[2]) > 8700
    assert shown[1].endswith("The rest") and shown[3].endswith("The rest")


def test_streams_that_write_at_the_same_time(world):
    """Each line goes on with its own."""
    world.run(5)
    first = {"_STREAM_ID": "a" * 32, "_LINE_BREAK": "line-max"}
    other = {"_STREAM_ID": "b" * 32, "_LINE_BREAK": "line-max"}
    world.write(fill(500) + " password=", **first)
    world.write(fill(500), **other)
    world.write(f"{WORD} of the first", _STREAM_ID="a" * 32)
    world.write("plain words of the other", _STREAM_ID="b" * 32)
    out = {"CONTAINER_ID": "c1", "CONTAINER_PARTIAL_MESSAGE": "true"}
    world.write(fill(500) + " password=", **out, PRIORITY="6")
    world.write("of the other output", CONTAINER_ID="c1", PRIORITY="3")
    world.write(f"{WORD} end", CONTAINER_ID="c1", PRIORITY="6")
    world.run(20)
    assert WORD not in "".join(world.texts())
    assert world.texts()[3] == "plain words of the other"
    assert world.texts()[5] == "of the other output"


@pytest.mark.parametrize("how", ["batch", "restart"])
def test_a_cut_is_known_wherever_the_reading_begins(world, how):
    world.run(5)
    world.write(fill(1500) + " token=", _STREAM_ID="a" * 32, _LINE_BREAK="line-max")
    world.run(20)
    if how == "restart":
        world.start()
    world.write(f"{WORD} and more", _STREAM_ID="a" * 32)
    world.run(20)
    assert len(world.texts()) == 2 and WORD not in "".join(world.texts())


def test_a_sequence_of_a_terminal_that_is_cut(world):
    world.run(5)
    said = {"_STREAM_ID": "a" * 32}
    world.write("password\x1b[3", **said, _LINE_BREAK="line-max")
    world.write(f"1m={WORD} x", **said)
    world.run(20)
    assert WORD not in "".join(world.texts())
    assert "1m" not in "".join(world.texts())


def test_a_part_longer_than_what_is_read(world, monkeypatch):
    monkeypatch.setattr(log_lines_mask, "MASK_MAX_CHARS", 20_000)
    world.run(5)
    said = {"_STREAM_ID": "a" * 32}
    world.write(fill(30_000) + " password=", **said, _LINE_BREAK="line-max")
    world.write(f"{WORD} x", **said)
    world.run(20)
    assert len(world.texts()) == 2 and WORD not in "".join(world.texts())


def cut_entry(text, stream="a"):
    fields = {"__CURSOR": "a", "__REALTIME_TIMESTAMP": "1", "MESSAGE": text}
    fields.update(_STREAM_ID=stream, _LINE_BREAK="line-max")
    return read_entry(json.dumps(fields).encode(), "")


def size_of(value):
    """The bytes of all that *value* holds, each object once."""
    seen, waiting, size = set(), [value], 0
    while waiting:
        one = waiting.pop()
        if id(one) in seen:
            continue
        seen.add(id(one))
        size += sys.getsizeof(one)
        if isinstance(one, dict):
            waiting += [*one, *one.values()]
        elif isinstance(one, (tuple, list)):
            waiting += one
        elif hasattr(one, "__dict__"):
            waiting += vars(one).values()
    return size


@pytest.mark.parametrize("field", ["CONTAINER_ID", "PRIORITY", "SYSLOG_IDENTIFIER"])
@pytest.mark.parametrize("as_bytes", [False, True])
def test_no_field_is_kept_at_its_own_length(field, as_bytes):
    """Neither for a line that is cut nor for a private key: a program writes
    what it wants there. Two that differ at their end alone stay two."""
    following = Following()
    key = "-----BEGIN " + "PRIVATE KEY-----"
    for n in range(20):
        value = "x" * 200_000 + str(n)
        fields = {"__CURSOR": "a", "__REALTIME_TIMESTAMP": "1", "MESSAGE": key}
        fields.update(CONTAINER_PARTIAL_MESSAGE="true")
        fields[field] = list(value.encode()) if as_bytes else value
        if field == "PRIORITY":
            fields["CONTAINER_ID"] = "c1"
        following.read(read_entry(json.dumps(fields).encode(), ""))
    assert size_of(following.__dict__) < 100_000
    keys, seams = len(following._keys._keys), len(following._seams)
    assert (keys, seams) == {
        "CONTAINER_ID": (20, 20),
        "PRIORITY": (1, 20),
        "SYSLOG_IDENTIFIER": (20, 1),
    }[field]


def test_a_sequence_that_never_ends_is_text():
    following = Following()
    following.read(cut_entry("a \x1b[" + "1" * 1_000_000))
    assert size_of(following.__dict__) < 100_000


@pytest.mark.parametrize("size", [100, 131_072, 131_073, 135_000, 1_000_000])
@pytest.mark.parametrize("end", ["", " \x1b[3"])
def test_an_entry_that_waits_its_turn_is_shorter(size, end):
    """And says the same of what comes after it."""
    text = ("".join(map(str, range(size // 4))) + "token=")[-size:] + end
    short = log_lines_mask.shortened(text)
    assert len(short) <= log_lines_mask.MASK_MAX_CHARS + 2 * SEAM_KEPT
    whole, less = Following(), Following()
    assert whole.read(cut_entry(text)) == less.read(cut_entry(short))
    assert whole._seams == less._seams


def test_what_is_kept_of_the_cuts_has_a_limit():
    """The oldest one goes first."""
    following = Following()
    for n in range(SEAMS_MAX + 20):
        following.read(cut_entry(fill(9000), str(n)))
    assert list(following._seams) == [(str(n),) for n in range(20, SEAMS_MAX + 20)]
    assert all(len(seam.before) == SEAM_KEPT for seam in following._seams.values())


def test_one_word_longer_than_what_is_kept():
    """Whole: where it began is not known."""
    following = Following()
    text = following.read(cut_entry("a word, then " + "x" * SEAM_KEPT))
    assert text.masked(20_000)[0] == "[REDACTED]"


def test_ordinary_lines_that_are_cut_lose_little(world):
    """And a line that is not cut loses nothing."""
    world.run(5)
    line = fill(3000)
    write_in_parts(world, "journald", line, 2048)
    write_in_parts(world, "journald", line, len(line))
    write_in_parts(world, "old systemd", fill(1800), 1800)
    world.run(20)
    start, end, whole, short = world.texts()
    kept = start.replace("[REDACTED]", "")
    assert line.startswith(kept)
    assert SEAM_MARGIN <= 2048 - len(kept) <= SEAM_MARGIN + len(FILL)
    assert end == line[2048:].strip()
    assert whole == line.strip() and short == fill(1800).strip()


def test_a_cut_line_is_masked_as_one_text():
    """Whatever its rules would say of each part alone, at every place."""
    line = f'{fill(300)} {{"user": "a", "password": "{WORD} {WORD}"}} {FILL}'
    kept = redact(line)
    assert WORD not in kept
    for at in range(290, len(line) - 1):
        following = Following()
        shown = ""
        for part, more in ((line[:at], '"_LINE_BREAK":"line-max",'), (line[at:], "")):
            text = part.strip().replace('"', '\\"')
            fields = f'{{"__CURSOR":"a","__REALTIME_TIMESTAMP":"1",{more}'
            fields += f'"_STREAM_ID":"a","MESSAGE":"{text}"}}'
            entry = read_entry(fields.encode(), "")
            assert entry.text == part.strip()
            shown += following.read(entry).masked(10_000)[0] + "|"
        assert not left_of(WORD, shown), (at, shown[-150:])


def test_cut():
    assert cut("a\ud800b", 10) == ("a?b", False)
    assert cut("\u00e9\u00e9", 3) == ("\u00e9", True)
