"""What leaves of the text and of the name of a line, for log_lines.py: masked
by logs.redact(), with what one line alone cannot tell.

`Following` holds what the lines read so far say of the next ones: the private
keys being written (logs.KeyLines), and the lines that the journal holds in
several entries, since journald cuts a long one, and so does the one who runs a
container. Such a line is read as one text on both sides of each cut, and where
nobody can say what was under way at the cut, all of its next part is masked.
"""

import re
from functools import lru_cache
from typing import NamedTuple, Optional

from fivenines_agent.logs import (
    ENDS,
    SEAM_KEPT,
    SEAMS_MAX,
    KeyLines,
    goes_on,
    left_open,
    redact,
    redact_excerpt,
    redact_tracked,
)

MASK_MAX_CHARS = 131_072  # read of one text; more than a cut line holds
MASK_MARGIN = 8192  # not sent, at the end of a text read in part
IDENT_CHARS = 128
IDENT_READ, IDENT_MARGIN = 1024, 256  # the same two, of a program's name

# What closes each of the quotes of ENDS. A value whose quote is not closed in
# the last SEAM_KEPT characters may have begun before them, and so may one
# without quotes.
_CLOSED = {
    quote: re.compile(rf"(?<!\\){re.escape(quote)}(?=[\s,;|)\]}}\"'])")
    for quote in ('"', "'", '\\"', "\\'")
}

# The escape sequences of a terminal: colours, a title, a link. Taken out
# before the masking.
_ESCAPE = re.compile(
    r"(?:\x1b\[|\x9b)[0-?]*+[ -/]*+[@-~]"
    r"|\x1b[\]PX^_][^\x07\x1b\n]*+(?:\x07|\x1b\\)"
    r"|\x1b(?:[ -/]*+[0-~])?"
)
# One that a cut leaves without its end, kept until the next part comes.
_ESCAPE_CUT = re.compile(
    r"(?:\x1b\[|\x9b)[0-?]{0,256}+[ -/]{0,16}+\Z|\x1b[ -/]{0,16}+\Z"
)


def plain(text):
    """*text* without the escape sequences of a terminal."""
    return _ESCAPE.sub("", text) if "\x1b" in text or "\x9b" in text else text


def cut(text, limit):
    """(*text* in at most *limit* bytes, whether it was cut)."""
    data = text.encode("utf-8", errors="replace")
    if len(data) <= limit:
        return data.decode("utf-8"), False
    return data[:limit].decode("utf-8", errors="ignore"), True


def ident(name):
    """A program's name, masked. It chose it, and it can be as long as an
    entry: a part is read, whose end is masked when there is more."""
    return _ident(name[: IDENT_READ + 1])


@lru_cache(maxsize=256)
def _ident(name):
    more = len(name) > IDENT_READ
    name = plain(name[:IDENT_READ])
    spans = [(max(0, len(name) - IDENT_MARGIN), len(name))] if more else []
    return cut(redact_excerpt(name, IDENT_CHARS, spans), IDENT_CHARS * 4)[0]


class Text(NamedTuple):
    """What an entry says, before the masking."""

    text: str
    spans: list  # to mask besides what redact() masks
    whole: bool

    def masked(self, limit):
        """(the text masked, THEN cut at *limit* bytes, whether it was cut)."""
        shown, was_cut = cut(redact(self.text, self.spans), limit)
        return shown, was_cut or not self.whole


class _Seam(NamedTuple):
    before: Optional[str]  # the end of what came before the cut, None: unknown
    escape: str  # of an escape sequence, when it was cut too


_UNKNOWN = _Seam(None, "")


def _began_before(before, text):
    """Where the value under way at the end of *text* began, when that is
    before the last SEAM_KEPT characters, else None."""
    whole = before + text
    kept = len(whole) - SEAM_KEPT
    if kept <= 0:
        return None
    for end, held in ENDS:
        closed = _CLOSED.get(end)
        if whole.find(held, 0, kept) < 0 or closed and closed.search(whole, kept):
            continue
        hidden = redact_tracked(f"{whole}x{end}")[1]
        at = len(whole)
        while at and at - 1 in hidden:
            at -= 1
        if at < kept:
            return max(0, at - len(before))
    return None


def shortened(text):
    """As much of *text* as Following reads, for an entry that waits its turn."""
    return text[: MASK_MAX_CHARS + 1]


class Following:
    def __init__(self):
        self._keys = KeyLines()
        self._seams = {}

    def copy(self):
        other = Following()
        other._keys = self._keys.copy()
        other._seams = dict(self._seams)
        return other

    def lose(self, stream):
        """An entry of *stream* could not be read: what it left under way is
        not known."""
        self._cut_at(stream, _UNKNOWN)

    def under_way(self):
        """The streams whose last entry was cut."""
        return set(self._seams)

    def _cut_at(self, stream, seam):
        self._seams.pop(stream, None)
        while len(self._seams) >= SEAMS_MAX:
            del self._seams[next(iter(self._seams))]
        self._seams[stream] = seam

    def read(self, entry):
        """The Text of *entry*, the next one of the journal's. Of one over
        MASK_MAX_CHARS only the start is read, and the last MASK_MARGIN
        characters of that are masked whole: a secret cut there may be one no
        rule knows."""
        seam = self._seams.pop(entry.stream, None)
        text = entry.text
        if seam:
            text = seam.escape + text
        whole = len(text) <= MASK_MAX_CHARS
        escape = _ESCAPE_CUT.search(text) if entry.broken else None
        if escape:
            text = text[: escape.start()]
        text = plain(text[:MASK_MAX_CHARS])
        before = seam.before if seam else ""
        if entry.broken:  # first of all: the rest can fail on an odd text
            self._cut_at(entry.stream, _UNKNOWN)
        spans = list(self._keys.hidden(entry.source, text))
        if before is None:
            return Text(text, [(0, len(text))], whole)
        if not whole:
            spans.append((max(0, len(text) - MASK_MARGIN), len(text)))
        elif entry.broken:
            began = _began_before(before, text)
            if began is None:
                last = (before + text)[-SEAM_KEPT:]
                self._cut_at(entry.stream, _Seam(last, escape[0] if escape else ""))
                spans.append(left_open(before, text))
            else:
                spans.append((began, len(text)))
        if before:
            spans += goes_on(before, text)
        return Text(text, spans, whole)
