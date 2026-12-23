"""The one parser of the Prometheus text exposition format.

Every collector that reads a ``/metrics`` page goes through ``iter_samples``;
what differs between them is which names they want and what they do with the
samples. Before it, ``tsdb.py`` and ``inference_metrics.py`` each held a copy
that ended the labels at the first ``}``, so ``{mountpoint="/mnt/} 7 x"} 5``
read as 7 (Five-Nines-io/fivenines_server#3537).

What it promises:

- STREAMED. It takes the page as an iterable of byte chunks
  (``http_body.iter_capped_body``) and holds one chunk and at most
  ``MAX_LINE_BYTES`` of an unfinished line, never the page: a page can be 8 MB
  and the agent runs on small machines.
- NAME FIRST. ``wanted(name)`` decides before anything else of the line is
  decoded or parsed. It is called once per run of consecutive lines carrying
  the same name, so a caller can sniff names in it without paying per sample.
- LABELS AS THEY CAME. Quotes are scanned and the format's three escapes are
  undone (``\\\\``, ``\\"``, ``\\n``; a backslash before anything else stays, as
  Prometheus leaves it). Nothing is cleaned: a value can hold a newline or any
  control character, and what a caller logs or ships of it is the caller's
  business (``scrub.py``).
- NEVER A GUESS. A line of a wanted name that cannot be read yields
  ``(name, None, None)`` instead of a number read somewhere else in it, and
  instead of silence: a caller that sends a family whole or not at all needs to
  know that one of its lines was lost.
- Lines end at ``\\n`` alone (a ``\\r`` before it is dropped). ``str.splitlines``
  also splits at U+2028, form feeds and others, inside a label value too.

What it does not do: a value is a float as written, NaN and infinities
included, for the caller to judge; timestamps and exemplars are not read; and a
page whose last line has no ``\\n`` has that line read as it stands, since
nothing in the text tells a cut page from an exporter that forgot the newline
(a caller that must know keeps the last byte of the chunks it passes on). A line
that opens with ``{`` is not read either: Prometheus 3 writes a sample that way
only when its metric's name is not a plain word.
"""

import re

# A line longer than this, the blanks it starts with left out, is not read: a
# wanted one reads as unreadable, any other is skipped, and neither is ever held
# whole. Linux caps a path at 4096
# bytes, so the longest line node_exporter writes is a few of those.
MAX_LINE_BYTES = 64 * 1024

# The name of a line, up to what may follow it. Never empty.
_NAME = re.compile(rb"[^ \t{\r]+")

# One label pair, up to the comma or the brace after it: without that, an
# unescaped quote in a value would read as the start of another label. The name
# may be quoted (Prometheus 3's UTF-8 names). The quantifiers over a quoted
# string are possessive, so an unclosed quote fails in one pass.
_LABEL = re.compile(
    r'[ \t]*(?:([a-zA-Z_][a-zA-Z0-9_]*)|"((?:[^"\\]|\\.)*+)")'
    r'[ \t]*=[ \t]*"([^"\\]*+(?:\\.[^"\\]*+)*+)"[ \t]*(?:,|(?=\}))'
)
_LABELS_END = re.compile(r"[ \t]*\}")

# The value, up to a blank or the line's end. Not left to float() alone, which
# also reads "1_000" and drops a control character on either side.
_VALUE = re.compile(rb"[ \t]*([a-zA-Z0-9.+-]+)(?:[ \t]|\Z)")

_ESCAPE = re.compile(r'\\([\\"n])')
_UNESCAPED = {"\\": "\\", '"': '"', "n": "\n"}


def iter_samples(chunks, wanted):
    """Yield ``(name, labels, value)`` for the samples of the wanted names.

    Args:
        chunks: the page, as an iterable of ``bytes`` cut anywhere.
        wanted: called with a metric name, returns whether its samples are
            wanted. Asked again whenever the name differs from that of the
            sample line before, so the same name can be asked twice.

    Yields:
        ``labels`` is a dict (of the last pair for a name given twice) and
        ``value`` a float; both are None for a line that cannot be read.
    """
    current = None
    keep = False
    for line in _iter_lines(chunks):
        if not line or line[:1] == b"#":
            continue
        match = _NAME.match(line)
        if match is None:
            # A line of blanks, or one that starts with a blank.
            line = line.lstrip(b" \t")
            match = _NAME.match(line)
            if match is None or line[:1] == b"#":
                continue
        raw_name = match.group()
        if raw_name != current:
            current = raw_name
            name = raw_name.decode("utf-8", "replace")
            keep = wanted(name)
        if keep:
            labels, value = _read_sample(line, match.end())
            yield name, labels, value


def _iter_lines(chunks):
    """Yield the lines of a page, without their ``\\n``.

    A line that runs across chunks is held without the blanks it starts with and
    up to two bytes past MAX_LINE_BYTES (a carriage return and one more), enough
    for _read_sample to refuse it and for its name to be known. Only the new chunk is searched for a
    newline, so a page that arrives byte by byte is not read quadratically.
    """
    held = bytearray()
    for chunk in chunks:
        end = chunk.rfind(b"\n")
        if end != -1:
            lines = chunk[:end].split(b"\n")
            if held:
                lines[0] = bytes(held) + lines[0]
                held.clear()
            yield from lines
        rest = chunk[end + 1 :]
        if not held:
            rest = rest.lstrip(b" \t")
        held += rest[: MAX_LINE_BYTES + 2 - len(held)]
    if held:
        yield bytes(held)


def _read_sample(line, name_end):
    """Read what follows the name: ``(labels, value)``, or ``(None, None)``."""
    if line.endswith(b"\r"):
        line = line[:-1]
    if len(line) > MAX_LINE_BYTES:
        return None, None
    labels = {}
    rest = line[name_end:].lstrip(b" \t")
    if rest[:1] == b"{":
        text = rest.decode("utf-8", "replace")
        end = _read_labels(text, labels)
        if end is None:
            return None, None
        rest = text[end:].encode("utf-8")
    match = _VALUE.match(rest)
    if match is None:
        return None, None
    try:
        return labels, float(match.group(1))
    except ValueError:
        return None, None


def _read_labels(text, labels):
    """Fill ``labels`` from ``{...}`` and return where it ends, or None."""
    position = 1
    while True:
        match = _LABEL.match(text, position)
        if match is None:
            break
        position = match.end()
        name, quoted_name, value = match.groups()
        if name is None:
            name = _unescape(quoted_name)
        labels[name] = _unescape(value) if "\\" in value else value
    end = _LABELS_END.match(text, position)
    return end.end() if end else None


def _unescape(text):
    return _ESCAPE.sub(lambda match: _UNESCAPED[match.group(1)], text)
