"""Incident log capture (Brique A): retroactive journald slice -> enriched digest.

The LogUploader thread calls build_capture_bundle(job) per capture command. It
reads a bounded `journalctl` slice, the last lines of the window, for no longer than
_CAPTURE_TIMEOUT (journalctl.py), then turns it into an LLM-oriented enriched digest:
per-severity counts plus, per error fingerprint, a redacted representative excerpt.

V1 posture is "digest": raw lines never leave the box, only redacted excerpts.
Raw opt-in is a follow-up. Redaction is best-effort (it will miss novel secret
formats); the digest default is the mitigation.

    journalctl -r -u <unit> --since @<epoch> -o json   (timeout, clean env)
          |  put back in the order of time, entries [{priority, message}]
          v
    build_digest: counts by severity + group by fingerprint(masked) + redact excerpt
          |
          v
    bundle {capture_id (ack), unit, posture, truncated, redaction, digest, raw=None}
"""

import base64
import binascii
import hashlib
import json
import re
import time
from array import array
from bisect import bisect_left
from contextlib import closing
from itertools import compress, islice
from typing import NamedTuple
from urllib.parse import quote, unquote

from fivenines_agent import journal_policy
from fivenines_agent.debug import log
from fivenines_agent.journalctl import Journalctl, OutOfTime

_CAPTURE_TIMEOUT = 30  # seconds; matches packages.py (timeout-the-data-path)
_DEFAULT_LINES = 1000
# Hard agent-side ceiling on captured lines, independent of the backend-supplied
# `lines`. The whole slice is held in RAM before any digest truncation, so an
# unbounded backend value (over an ancient --since) would be a one-request OOM.
# The backend is trusted-but-verify: enforce our own resource bound regardless
# of what it asks for.
_MAX_CAPTURE_LINES = 10000
# Read before those: a private key can begin there.
_LINES_BEFORE = 1000
# Of which a trace is taken up from its first line: one that begins further
# back would lose its last line, the error itself (_MAX_ASSEMBLED_LINES).
_TRACE_BEFORE = 200
_MAX_FINGERPRINTS = 50
MAX_EXCERPT = 500
# Raise it when the rules change what is masked.
REDACTION_VERSION = 4

_journalctl = Journalctl()

SEVERITY_RANK = {"info": 0, "warn": 1, "error": 2}


# The labels of the generic secret assignment: the last component of a
# label (`access_token`, `client_secret`, `x-api-key`, `db.password`); a bare
# `key` only after a word that makes it one (`secret_key`, `private_key`).
_CREDENTIAL_LABELS = (
    r"password|passwd|pwd|secret|token|apikey|authorization|"
    r"(?:api|access|secret|private|client)[_.-]?key"
)
# The components before that last one, each ended by `_`, `.` or `-`. Read
# only from where a label's run starts (_LABEL_START): one split of a run, so
# linear; from each component, every component after it would be rescanned.
_LABEL_PREFIX = r"(?:[A-Za-z0-9]*[_.-])*"
_LABEL_START = r"(?<![A-Za-z0-9_.-])"
# More labels, and the two-character assignments (Ruby and PHP hashes, `:=`).
# _more_values and _MORE_KEYS read them, on the text as it was given, not the
# rules, which read _CREDENTIAL_LABELS alone: a rule that took their values
# would take the start of what the same or a later rule reads
# (`passphrase: token: x`, `{"DB_PASS": "{\"token": "x"}`). `pass` needs a word
# before it: `pass: 12 fail: 3` counts tests. nginx's directives (`proxy_pass`,
# in lowercase and with no word before) name an address, not a secret; what
# that address holds, the connection string rule reads.
_ADDRESS_NAMES = ("proxy", "fastcgi", "uwsgi", "scgi", "grpc", "memcached")
_MORE_LABELS = (
    r"pgpassword|passphrase|rediscli_auth|(?<=[A-Za-z0-9][_-])(?!(?-i:(?:"
    + "|".join(rf"(?<=\A{name}_)|(?<=[^A-Za-z0-9_-]{name}_)" for name in _ADDRESS_NAMES)
    + r")pass\b))pass"
)
ARROW = r"(?:=>|:=)"
# What a scheme's credentials never are: another scheme word (a client's
# doubled prefix) or a label with its assignment (logfmt's
# `authorization=basic password=x`) with a value, which the generic rule
# reads instead, or ceph's `key=` in the shape the cephx rule reads; a token
# that only ends like one (`Ab3x9Kq-token=`, at the end of its line, or
# `-key=x7Yz`) is still a token.
_NOT_CREDENTIALS = (
    r"(?!(?:basic|bearer|negotiate|ntlm)\b)(?!"
    + _LABEL_PREFIX
    + r"(?:"
    + _CREDENTIAL_LABELS
    + r")\b\s*[=:]\s*\"?'?[^\s\"'])"
    + r"(?!key\s*[=:]\s*[\"']?[A-Za-z0-9+/]{20,})"
)
# What may stand between a quoted key and its value: blanks (also the escaped
# \t \n \r of a nested JSON document, lowercase, when no letter follows),
# then `=` or `:`. Every encoded `n`, `r` or `t` is matched case-sensitively
# under the rules' `(?i)`: `\Temp` is a path, not an encoded tab.
_BLANKS = r"\s*(?:\\+(?-i:[tnr])(?!\w)\s*)*"
# What follows a value that ends there: closing brackets and separators, then a
# blank, a quote, an encoded line end or the text's end, or the next field.
_WHOLE = (
    r"(?=[)}\],;]*(?:[\s\"']|\\+(?:[\"']|(?-i:[nrt]))|\Z)"
    r"|[)}\]]*[,;]:?[\w.\-]+[=:])"
)
# The names of the counters and scores that end in `pass`, every word of them:
# what a mail server checks, and what a test run or a health check counts. Any
# other name (`db_pass`) is a credential's, its value a number or not.
_COUNTED = (
    r"(?:(?:spf|helo|dkim|dmarc|arc|iprev|bimi|(?:test|unit|case|check|step|spec|"
    r"suite|scenario|assert|assertion|healthcheck|probe)s?|health|smoke|e2e|ci|"
    r"total|num|count|first|second)[_.\-])+pass"
)
# Where a label of _MORE_LABELS may start: not at a counter or a score, such as
# `spf_pass=1`, `"tests_pass": 42` or `SPF_PASS=-0.001`.
NOT_A_COUNTER = "".join(
    rf"(?!{name}\b(?:\\*[\"'])?{_BLANKS}(?:{ARROW}|[=:]){_BLANKS}(?:{value}){_WHOLE})"
    for name, value in (
        (rf"(?-i:{_COUNTED})", r"\d{1,4}|true|false"),
        (_COUNTED, r"-\d{1,2}(?:\.\d{1,3})?|\d{1,2}\.\d{1,3}"),
    )
)
# A quoted key is a member of a structure: its opening quote, behind 0, 1, 3
# or 7 backslashes (JSON quoted 0 to 3 times), follows at most 12 blanks
# after `{`, or after a comma that ends a value (a quote, a digit, `}`, `]`,
# true, false, null, None: `{"a": 1, "token": ...}`, `{'token': ...}`,
# `\", \"token\":`), so `Failed to parse "token": "bad escape"` and
# `Syntax error, "token": "identifier"` are no keys. One lookbehind per
# shape: a lookbehind has a fixed width.
_KEY_OPENERS = (r"\{", r"[\"'0-9}\]],", "true,", "false,", "null,", "none,")
_KEY_CONTEXT = (
    "(?:"
    + "|".join(
        r"(?<=" + opener + r"\s" * blanks + r"\\" * escapes + r"[\"'])"
        for opener in _KEY_OPENERS
        for blanks in range(13)
        for escapes in (0, 1, 3, 7)
    )
    + ")"
)


# The lookahead first checks that an assignment follows the label, capturing
# the label as group 1, then the first lookbehind the two characters every
# shape ends with, so the others run only where both can match (a JSON list
# of quoted labels, `["pwd", "pwd", ...]`, otherwise cost every lookbehind at
# each of them); the label is then read again as the group it captured.
def _quoted_key(labels, start):
    """Regex for a quoted key and its assignment, for _quoted_member()."""
    return (
        start
        + r"(?=("
        + _LABEL_PREFIX
        + r"(?:"
        + labels
        + r"))\b\\*[\"']"
        + _BLANKS
        + r"[=:])(?<=[{,\s\\][\"'])"
        + _KEY_CONTEXT
        + r"\1\\*[\"']"
        + _BLANKS
        + "[=:]"
    )


def _value_end(own):
    """Lookahead for what may follow the closing quote of a value opened with
    a bare quote `own`: a blank, a separator (,;|), a closing bracket, the
    other quote, or the text's end; not its own quote (an empty field after
    it: `path=""`) nor a backslash (`path="\\\\host\\x"`). Any other character
    makes that quote the opening quote of another field
    (`{"token":"cut error=EIO path="/tmp"`), not the value's end."""
    other = "\"'".replace(own, "")
    return rf"(?=[\s,;|)}}\]{other}]|\Z)"


# The `=` and `:` a value's rest may hold: an `=` before another `=`, a blank,
# a quote, a backslash or the text's end (base64 padding: `"Basic ZGVtbw=="`)
# and a `:` before anything but a blank (`https://`, `12:30`). Any other is
# the assignment of a later field (`error=EIO`, `error: EIO`), whose opening
# quote could pass for the value's closing one (`{"token":"cut error=EIO
# path="..."`): the rest is not read past it.
_NOT_AN_ASSIGNMENT = r"=(?=[=\s\"'\\]|\Z)|:(?=\S)"


# The loops below are unrolled (`plain*(?:(?:special)plain*)*`, the special
# items starting with a character `plain` excludes): a loop over alternatives
# saves a backtracking state per character it reads (180 bytes, so 92 MiB for
# a 512 KiB quoted value), while a run of one character class saves none.


def _rest_of_value(own, other, bare=False, loose=False):
    """Regex for the value in `own` quotes of a quoted key, opened with a bare
    quote, read WHOLE up to its closing quote: spaces and escaped quotes
    included. A run of backslashes and the character after it, a quote
    included, is one escape whatever the run's length, since a value written
    twice with different escapes (a JSON document inside a Python repr:
    `\\\\"`) cannot be told from a literal backslash; that over-redaction is
    the safe side. It matches only a value whose closing quote (_value_end)
    comes before `other`, an encoded line end (a run of backslashes before
    `n` or `r`), an assignment (_NOT_AN_ASSIGNMENT), a line's end and the
    text's end, and fails elsewhere, after reading at most up to the next
    quote or line's end, which no earlier such read passed (each starts
    after a quote), so it stays linear.

    `bare`: the value of a bare key (_QUOTED_VALUE), where `other` ends the
    value only right after `=` or `:`, as the opening quote of a later field
    (`can't`, `say "hi" now`), and which may hold an assignment when its
    closing quote does not follow one (`path="`), so could not open a field.

    `loose`: a bare key's (_LOOSE), which a backslash before `n` or `r` does
    not end either (`'demo\\new'`), since its closing quote follows."""
    q, o = own, other
    plain = rf"[^{q}{o}\\\r\n=:]*"
    escape = rf"\\+(?-i:[^\\{'' if bare else o}\r\n{'' if loose else 'nr'}])"
    inner = rf"|{_INNER_QUOTE}{o}" if bare else ""
    whole = rf"{plain}(?:(?:{_NOT_AN_ASSIGNMENT}|{escape}{inner}){plain})*{q}"
    if bare:
        whole = (
            rf"(?:{whole}|{plain}(?:(?:[=:]|{escape}{inner}){plain})*"
            rf"{_INNER_QUOTE}{q})"
        )
    return whole + _value_end(q)


# What precedes a quote that opens no field.
_INNER_QUOTE = r"(?<![=:])"


def _cut_value(other, escaped=""):
    """Regex for the value of a bare key whose quote does not close on its
    line, or closes past a later field: its words up to a quote of its own,
    the line's end (an encoded one too) or a later field, `name=` before a
    value or `name:` before a blank or a quote, whatever is inside its first
    word. `escaped`: the quotes a run of backslashes does not take with it.
    Each word is read once more at most, by the lookahead, and the loops are
    possessive: nothing after them could make them give a word back, and they
    keep no state for one."""
    plain = r"[^\s\"'\\]*"
    word = (
        rf"{plain}(?:(?:\\+(?-i:[^\\\snr{escaped}])|{_INNER_QUOTE}{other})"
        rf"{plain})*+"
    )
    field = r"[\w.\-]+(?:=(?![=\s]|\Z)|:(?=[\s\"']))"
    return rf"{word}(?:[^\S\r\n]++(?!{field}){word})*+"


def _escaped_value(own, run, other, bare=False, loose=""):
    """Regex for a value opened with a run of N backslashes and `own`, N
    being 1, 3 or 7 (JSON quoted inside a string once, twice or three
    times), the run in group `run`, read WHOLE up to its closing quote
    (_value_end, where a backslash may also follow it as part of a shorter
    run before a quote, which closes a string the value sits in, or before
    an encoded `n`, `r` or `t` of the value's own depth, (N + 1) / 2
    backslashes (pretty-printed JSON inside a string; a longer run starts
    with a literal backslash, a UNC path's):
    `\\\\\\"a b\\\\\\"\\"}`, but not `path=\\"\\"`): a quote after a run of N + k * (2N + 2) backslashes, the
    run that decodes, level by level, to the same closing quote (a literal
    quote or backslash in the value has another length: 3 or 5 at N = 1). A
    value that does not close before a quote after fewer than N backslashes
    (which closes a string the value sits in:
    `{\\"msg\\": \\"token=\\\\\\"cut\\", \\"error\\": ...}`), a line's end, an
    encoded one (a run of backslashes before `n` or `r`), an assignment
    (_NOT_AN_ASSIGNMENT), the text's end and
    `other` is masked up to its first blank, quote or backslash only. Each
    run is read whole, so its length is compared once; a read that fails
    stops at the first of those, or at a run of N before a quote, which no
    earlier failed read of the same depth passed; with three depths, no
    character is read by more than three failed reads, so it stays linear
    (any depth allowed, ever deeper reads rescanned the same text). `bare` as
    in _rest_of_value, a value that does not close being _cut_value's. `loose`
    as there too: the lookahead for how the value starts, `closing` in it being
    its closing quote; one that does not close is not read."""
    q, o = own, other
    closing = rf"(?:(?P={run})(?P={run})\\\\)*(?P={run}){q}"
    shallow = rf"(?!(?P={run}))\\*{q}"
    # an encoded `n`, `r` or `t` of the value's own depth: (N + 1) / 2
    # backslashes, 1, 2 or 4 (a longer run holds a literal backslash)
    line = rf"(?({run}_7)\\{{4}}|(?({run}_3)\\{{2}}|\\))"
    plain = rf"[^{q}{o}\\\r\n=:]*"
    e = ("" if bare else o) + ("" if loose else "nr")
    inner = rf"|{_INNER_QUOTE}{o}" if bare else ""
    first = _FIRST_ESCAPED if bare else "(?=[A-Za-z0-9])"
    cut = _cut_value(o, "\"'") if bare else r"[^\s\"'\\]*"
    if loose:
        first, cut = loose.replace("closing", closing), "(?!)"
    escape = rf"(?!{closing})(?!{shallow})\\+(?:{q}|(?!(?-i:[\\{e}\r\n])))"
    whole = rf"{plain}(?:(?:{_NOT_AN_ASSIGNMENT}{inner}|{escape}){plain})*{closing}"
    if bare:
        whole = (
            rf"(?:{whole}|{plain}(?:(?:[=:]{inner}|{escape}){plain})*"
            rf"{_INNER_QUOTE}{closing})"
        )
    return (
        rf"(?P<{run}>(?P<{run}_7>\\{{7}})|(?P<{run}_3>\\{{3}})|\\){q}"
        rf"{first}(?:{whole}(?=[\s,;|)}}\]\"']|(?!(?P={run}))\\+[\"']|{line}(?-i:[nrt])|\Z)"
        rf"|{cut})"
    )


# How the value of a bare key starts, past its opening quote: a quote that a
# blank, a separator or a bracket follows closes a string around the label
# instead (`msg="missing password:" error=EIO`, `input("Password:")`), and so
# does one before `.`, `+`, `-` or `:` with no word right after it (`Expected
# "token:". Got ...`). Backslashes start a value, but for an encoded line end
# or tab; past an escaped quote, only with a word right after them
# (`password=\"\" x` is empty).
_FIRST_PLAIN = r"[^\s\"'\\,;:|)}\]>.+\-]|[.+\-:]\w"
_FIRST = rf"(?={_FIRST_PLAIN}|\\++(?!(?-i:[nrt])|\s|\Z))"
_FIRST_ESCAPED = rf"(?={_FIRST_PLAIN}|\\+(?:[\"']|(?!(?-i:[nrt])))\w)"


def _whole_quoted(name):
    """Regex for a quoted value, whole or cut (_cut_value), as the value of a
    bare key; `name` tells its groups from those of another pattern's."""
    return "|".join(
        rf"{own}{_FIRST}(?:{_rest_of_value(own, other, bare=True)}"
        rf"|{_cut_value(other)})|{_escaped_value(own, run, other, bare=True)}"
        for own, other, run in (('"', "'", name + "_dq"), ("'", '"', name + "_sq"))
    )


# The blanks at the start of a value, encoded ones too.
_SPACES = r"(?:[^\S\r\n]|\\+(?-i:[nrt])(?!\w))*+"


def _opens(own):
    """Lookahead for how a value that _FIRST refuses can start (a blank, a `,`,
    a backslash before `n`), or any other: not when nothing but blanks, encoded
    ones too, and punctuation come before the next blank or quote
    (`"password:", "x"`, `"password: " + x`)."""
    return rf"(?!{_only_punctuation(own)})"


def _only_punctuation(own):
    """Regex for nothing but blanks and punctuation before the next blank or
    quote."""
    return rf"{_SPACES}[,;:|)}}\]>.+\-]*+(?:\s|\\*{own}|\Z)"


# A quoted value whose start or whose backslashes the patterns above refuse,
# read whole, up to its closing quote. Read beside them, never in their place:
# a value read whole can hold the label of the next one, which would then not
# be read (`a='b\\nc' password='d e'`, its first quote a closing one).
_LOOSE = "|".join(
    rf"{own}{_opens(own)}{_rest_of_value(own, other, bare=True, loose=True)}"
    rf"|{_escaped_value(own, run, other, bare=True, loose=_opens(own))}"
    for own, other, run in (('"', "'", "loose_dq"), ("'", '"', "loose_sq"))
)


# The quoted values that _opens refuses (`". x"`), whole, those of blanks alone
# left out. Their quote may as well close a string that ends with the label:
# _quote_opens() tells.
_ODD = "|".join(
    rf"{own}{odd}{_rest_of_value(own, other, bare=True, loose=True)}"
    rf"|{_escaped_value(own, run, other, bare=True, loose=odd)}"
    for own, other, run, odd in (
        (*names, rf"(?!{_SPACES}\\*{names[0]})(?={_only_punctuation(names[0])})")
        for names in (('"', "'", "odd_dq"), ("'", '"', "odd_sq"))
    )
)


# The value of a bare key in quotes, whole, for the labels of the generic
# assignment rule, which reads it up to its first blank or quote; then the
# same, _LOOSE, and _ODD.
_QUOTED_VALUE, _LOOSE_VALUE, _ODD_VALUE = (
    re.compile(
        r"(?i)"
        + _LABEL_START
        + _LABEL_PREFIX
        + r"(?:"
        + _CREDENTIAL_LABELS
        + r")\b\s*[=:](?P<gap>\s*)(?P<value>"
        + value
        + ")"
    )
    for value in (_whole_quoted("bare"), _LOOSE, _ODD)
)


def _quoted_member(labels, start=""):
    """Regex for a quoted key among `labels`, `start` matching where it starts,
    and its value (the `value` group, the blanks before it included): quoted,
    also the first of a list, or a JSON number. A value opened with a bare
    quote and not closed on its line is read up to its first blank or quote
    only."""
    return (
        r"(?i)(?<=[{,\s\\][\"'])"
        + _quoted_key(labels, start)
        + r"(?P<value>"
        + _BLANKS
        + r"(?:\[\s*)?(?:\"(?:"
        + _rest_of_value('"', "'")
        + r"|[^\s\"']*)|'(?:"
        + _rest_of_value("'", '"')
        + r"|[^\s\"']*)|"
        + _escaped_value('"', "key_dq", "'")
        + "|"
        + _escaped_value("'", "key_sq", '"')
        + r"|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?(?![\w.@%+-])))"
    )


# The other values: of _MORE_LABELS, and, for every label, bare or quoted, what
# follows an ARROW (`:password=>"x"`, `'password' => 'x'`), also the first of a
# list. A quoted key needs no _KEY_CONTEXT before an arrow: a quoted label
# there is a key wherever it stands (`array('token' => 'x')`, the start of a
# line), when before a `:` it can be prose. That one is _MORE_KEYS's. After a
# `=` or a `:` (the `line` group) the value is on the same line: an empty
# `DB_PASS=` ends there, and a blank or a quote follows the `:`
# (`first-pass:v1` is an image, `db_pass:/data` a volume). `passphrase:` (the
# `prompt` group) can be ssh's or gpg's prompt, with a message after it.
_MORE_ASSIGNMENT = re.compile(
    r"(?i)"
    + _LABEL_START
    + NOT_A_COUNTER
    + _LABEL_PREFIX
    + r"(?:(?:"
    + _CREDENTIAL_LABELS
    + "|"
    + _MORE_LABELS
    + r")\b(?:\\*[\"'])?"
    + _BLANKS
    + ARROW
    + r"|(?P<line>(?P<prompt>passphrase\s*:)|(?:"
    + _MORE_LABELS
    + r")\b\s*[=:])(?:(?<==)|(?=[\s\"'\\])))(?P<gap>(?(line)[^\S\r\n]*|"
    + _BLANKS
    + r")(?:\[\s*)?)"
)
_MORE_KEYS = re.compile(_quoted_member(_MORE_LABELS, NOT_A_COUNTER))
# The same keys, their value read whole as a bare key's (_rest_of_value): beside
# _MORE_KEYS, which reads the other values.
_MORE_WHOLE_KEYS = re.compile(
    r"(?i)(?<=[{,\s\\][\"'])"
    + _quoted_key(_MORE_LABELS, NOT_A_COUNTER)
    + r"(?P<value>"
    + _BLANKS
    + r"(?:\[\s*)?(?:\""
    + _rest_of_value('"', "'", bare=True)
    + "|'"
    + _rest_of_value("'", '"', bare=True)
    + "))"
)
# The quoted keys of every label, their value read whole whatever it starts with
# and whatever its backslashes, or, behind an escaped quote and not closed, up to
# its first blank: beside the two above and the last of the rules.
_LOOSE_KEYS = re.compile(
    r"(?i)(?<=[{,\s\\][\"'])"
    + _quoted_key(_CREDENTIAL_LABELS + "|" + _MORE_LABELS, NOT_A_COUNTER)
    + r"(?P<value>"
    + _BLANKS
    + r"(?:\[\s*)?(?:"
    + "|".join(
        rf"{own}{_rest_of_value(own, other, bare=True, loose=True)}"
        rf"|{_escaped_value(own, run, other, bare=True, loose='(?!closing)')}"
        for own, other, run in (('"', "'", "keys_dq"), ("'", '"', "keys_sq"))
    )
    + r"|(?:\\{7}|\\{3}|\\)[\"'][^\s\"'\\]++))"
)
# Their values (_more_values): quoted, whole, or bare, as the generic rule
# reads one, with the scheme before it on the same line.
_MORE_QUOTED = re.compile(r"(?i)" + _whole_quoted("more"))
_MORE_LOOSE = re.compile(r"(?i)" + _LOOSE)
_MORE_ODD = re.compile(r"(?i)" + _ODD)
# What a match of _ODD_VALUE or _MORE_ODD holds, looked for first.
_ODD_START = re.compile(
    r"[=:>\[]\s*+(?:\\+[nrt]\s*+)*+\\*+[\"']"
    r"(?:[^\S\r\n]|\\+[nrt])*+[,;:|)}\]>.+\-]*+(?<![\"'])[\s\\\"']"
)
_SCHEME = re.compile(r"(?i)(?:basic|bearer|negotiate|ntlm)[^\S\r\n]+(?=\"?'?[^\s\"'])")
# An opening quote here is one _MORE_QUOTED refused: it opens a value only when
# a word follows its punctuation, else it closes a message (`"passphrase:"}`).
_BARE_VALUE = re.compile(r"(?:\\*[\"'](?=[^\s\"'\w\\]*\w))?[^\s\"']+")
# A bare value alone on its line, or up to what closes it: a `,`, a `;`, a
# bracket or a quote, _CLOSED being one of them inside its run
# (`passphrase: x,user: y`). The only bare one read after a `prompt`.
_ALONE = re.compile(r"[^\S\r\n]*(?:[\r\n,;)}\]]|\Z)|[\"']")
_CLOSED = re.compile(r"[,;)}\]]")
# How a value that is not a plain run may start: a quote, or a scheme.
_VALUE_OPENERS = "\"'\\bBnN"
# No value: a nil or a null that is the whole of it, up to a blank, a quote,
# the text's end or the next field, closing brackets aside (`{:token=>nil}`);
# `null.test` is one. Nor is a quote behind backslashes that opens none.
_NO_VALUE = re.compile(r"(?i)(?:nil|null)" + _WHOLE + r"|\\+[\"'](?![^\s\"'\w\\]*\w)")
# What a match of each holds, looked for first: most texts have none.
_QUOTED_ASSIGNMENT = re.compile(r"[=:]\s*\\*[\"']")
_MORE_HINTS = ("=>", ":=", "pass", "rediscli_auth")
_KEY_QUOTE = re.compile(r"[\"']" + _BLANKS + "[=:]")
_OPENING_QUOTE = re.compile(r"\\*[\"']|")
# The quotes _quote_opens counts, with the backslashes before each, and the line
# ends it starts again at. One between two letters is an apostrophe.
_COUNTED_QUOTE = re.compile(r"(?<!\\)\\*+(?:\"|(?<!\w)'|'(?!\w))|[\r\n]")

# Where a credential written bare may start: not inside a longer word; the
# end of a percent escape (`%3A`) or of an encoded tab or line end is none.
_WORD_START = r"(?:(?<![0-9A-Za-z])|(?<=%[0-9A-Fa-f][0-9A-Fa-f])|(?<=\\[nrt]))"
_AT_WORD_START = re.compile(_WORD_START)

# Tokens told by their own prefix, with no label: GitHub, GitLab, Docker,
# Slack, npm, PyPI, Stripe, OpenAI and Anthropic, Hugging Face, HashiCorp
# Vault, DigitalOcean, Shopify, Grafana, Google, AWS, SendGrid. The number is
# the shortest rest masked after the prefix; the whole rest goes. A failed
# read stops within that number of characters (SendGrid's, at the dot it needs,
# which no other read of its kind passes), so a run of prefixes is not
# rescanned. The first lookahead only saves time: the first letter of each.
_KNOWN_TOKEN = re.compile(
    r"(?=[ASdghnprswxy])" + _WORD_START + r"(?:gh[oprsu]_[0-9A-Za-z_]{30,}"
    r"[\w\-]*(?:\.[\w\-]+)*"
    r"|github_pat_[0-9A-Za-z_]{30,}"
    r"|gl(?:pat|oas|dt|rt|rtr|cbt|ptt|ft|imt|soat|ffct)-"
    r"[\w\-]{20,}(?:\.[\w\-]+)*"
    # of one length, and not a name with a commit's id behind it
    r"|glagent-(?![\w\-]{10}[0-9a-f]{40})[\w\-]{50}(?![\w\-])"
    r"|dckr_[op]at_[\w\-]{20,}"
    # a digit first, and no date: `xoxo-2026-12-23-build` is a version
    r"|xox(?!o-[0-9]{4}-[0-9]{2}-[0-9]{2}-)[a-z]-(?=[0-9])"
    r"(?:(?:[0-9A-Za-z]{1,19}-){1,4}[0-9A-Za-z]{20,}|(?:[0-9]+-){3}[0-9a-fA-F]{10,})"
    r"[\w\-]*(?:\.[\w\-]+)*"
    r"|xapp-[0-9]-[0-9A-Z]+-[0-9]+-[0-9A-Za-z]{20,}"
    r"|npm_[0-9A-Za-z]{30,}"
    r"|pypi-AgE[\w\-]{30,}"
    r"|[rs]k_(?:live|test)_[0-9A-Za-z]{16,}"
    r"|whsec_[0-9A-Za-z+/]{20,}=*"
    r"|sk-(?:ant|proj|svcacct|admin|or)-[\w\-]{30,}"
    r"|hf_[0-9A-Za-z]{30,}"
    r"|hv[bsr]\.[\w\-]{20,}(?:\.[\w\-]+)*"
    r"|do[opr]_v1_[0-9a-f]{40,}"
    r"|shp(?:at|ca|pa|ss)_[0-9A-Fa-f]{32,}"
    r"|gl(?:sa|c)_[\w+/]{32,}=*"
    r"|AIza[\w\-]{35}(?![\w\-])"
    r"|ya29\.[\w\-]{20,}(?:\.[\w\-]+)*"
    r"|A[KS]IA[0-9A-Z]{16}(?![0-9A-Za-z])"
    r"|SG\.[\w\-]{16,}\.[\w\-]{16,})",
    re.ASCII,
)


# A name made of words, or a path of such names, is no token, whatever it
# begins with (`hvs.release-controller-of-shop`).
_WORDS = re.compile(r"(?!xox|glimt-)(?:(?:[a-z]++[0-9]*+|[0-9]++)(?:[-_./]|\Z))+")

# password inside a connection string scheme://[user]:pass@host (read twice,
# see _REDACTIONS)
_CONNECTION_STRING = (
    re.compile(r"\b(\w+://[^:@\s/]*:)([^\s/]+)(@)"),
    r"\1[REDACTED]\3",
)


def _basic_credentials(match):
    """`Basic [REDACTED]` for a `Basic <token>` whose token decodes to
    printable `user:password` text, neither side empty, else the match as it
    is: `basic auth failed` or `Basic Authentication` decode to no such
    text, and `Basic Only` or `Basic Ok` to a `:` with nothing before it."""
    token = match.group(1)
    try:
        decoded = base64.b64decode(token + "=" * (-len(token) % 4), validate=True)
        text = decoded.decode("utf-8")
    except (binascii.Error, ValueError):
        return match.group(0)
    user, colon, password = text.partition(":")
    if colon and user and password and text.isprintable():
        return "Basic [REDACTED]"
    return match.group(0)


# Best-effort secret/PII redaction. Order matters: structured secrets before the
# generic key=value rule. Documented as best-effort - it WILL miss novel formats.
_REDACTIONS = [
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"), "[REDACTED_PRIVATE_KEY]"),
    # The rules up to the generic assignment run BEFORE the long-run rule
    # below, which would otherwise take their labels or their start: a
    # connection string's `//` and a user name of 36 characters or more, the
    # header of a JWT carrying a `kid`, a token's first 38 characters before
    # a `-` or `.`, a label glued to a path (`.../main/password=`), each
    # leaving the rest of the secret shown. Each is linear on any text: it
    # starts only where its run starts (a \b, or a lookbehind excluding its
    # own class), so it never rescans a long run from inside it.
    #
    # password inside a connection string scheme://[user]:pass@host. The \b
    # anchor is load-bearing: without it, `\w+://` re-tries the scheme match
    # at every offset of a long token (quadratic); with it, only at word
    # starts. The user may be empty (`redis://:pass@host`), and the password
    # holds a raw `@`: it ends at the last `@` before a `/` or a blank.
    _CONNECTION_STRING,
    # A JWT, also glued to what precedes it (`id_token_eyJ...`): started
    # where its run starts, once a lookahead (one scan of the run) has seen
    # the two dots, so the first `eyJ` in the run reaches them; group 1 keeps
    # what precedes it.
    (
        re.compile(
            r"(?<![A-Za-z0-9_-])(?=[A-Za-z0-9_-]*\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-])"
            r"([A-Za-z0-9_-]*?)eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+"
        ),
        r"\1[REDACTED_JWT]",
    ),
    # RFC 6750's b64token, its `=` padding included; never a token started
    # by `+` or `/` (`Bearer +Bearer x` would take `+Bearer`), nor what
    # _NOT_CREDENTIALS refuses.
    (
        re.compile(
            r"(?i)\bbearer\s+"
            + _NOT_CREDENTIALS
            + r"[A-Za-z0-9._~\-][A-Za-z0-9._~+/\-]*=*"
        ),
        "Bearer [REDACTED]",
    ),
    # The credentials of an Authorization or Proxy-Authorization header
    # after their scheme, which the generic rule below would take alone.
    (
        re.compile(
            r"(?i)\b((?:proxy-)?authorization\s*[=:]\s*)(basic|negotiate|ntlm)\s+"
            + _NOT_CREDENTIALS
            + r"[A-Za-z0-9._~+/\-]+=*"
        ),
        r"\1\2 [REDACTED]",
    ),
    # `Basic <token>` without its header (a proxy's log, curl -v), when the
    # token decodes to `user:password` (_basic_credentials).
    (
        re.compile(
            r"(?i)\bbasic\s+"
            + _NOT_CREDENTIALS
            + r"([A-Za-z0-9+/]+={0,2})(?![A-Za-z0-9+/=])"
        ),
        _basic_credentials,
    ),
    # generic secret assignment: key=value / key: value, the label read
    # whole from where its run starts (`access_token`, `x-api-key`)
    (
        re.compile(
            r"(?i)"
            + _LABEL_START
            + r"("
            + _LABEL_PREFIX
            + r"(?:"
            + _CREDENTIAL_LABELS
            + r"))\b\s*[=:]\s*\"?'?[^\s\"']+"
        ),
        r"\1=[REDACTED]",
    ),
    # Long opaque base64/hex run: PEM key bodies, API tokens, hashes, session
    # blobs. Before every rule below: they backtrack quadratically on long
    # unbroken alnum runs (measured: seconds of CPU on a 100KB token), and
    # redact() runs on the watchdog-bounded collection loop -- collapsing
    # every long run to a marker first bounds them all to short tokens.
    # Cosmetic cost: a >=38-char AWS-key run reads [REDACTED_BLOB] instead of
    # its specific marker; it is redacted either way. 38 (not 40): a cephx
    # secret is 38 base64 chars plus '==' padding and must not slip under the
    # threshold.
    (re.compile(r"[A-Za-z0-9+/]{38,}={0,2}"), "[REDACTED_BLOB]"),
    # The connection-string rule again, on what the long-run rule left: a
    # password holding a `/` stops the first reading at it, and once the
    # long-run rule has taken the `/` with the run around it, the rest of the
    # password reads up to its `@`.
    _CONNECTION_STRING,
    (re.compile(r"AKIA[0-9A-Z]{16}"), "[REDACTED_AWS_KEY]"),
    # cephx keyring material: `key = AQ...` / `key: AQ...`. A bare "key" label
    # is too common for the generic rule above, so this one additionally
    # requires a base64-looking value (>=20 chars) -- the shape ceph writes in
    # keyrings and quotes into its own parse errors.
    (
        re.compile(r"(?i)\bkey\s*[=:]\s*[\"']?[A-Za-z0-9+/]{20,}={0,2}"),
        "key=[REDACTED]",
    ),
    (
        # Started only where its local part starts: a run the long-run rule
        # leaves (dots break it) is otherwise rescanned from each of its
        # characters (6.5 s for 100 KB of `a.`).
        re.compile(
            r"(?<![A-Za-z0-9._%+\-])[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}"
        ),
        "[REDACTED_EMAIL]",
    ),
    # Quoted keys, after every rule above, on what they left: it only adds
    # masking, so it never shows what they masked (the generic rule never
    # takes a quoted key: a quote stands between its label and the `=` or
    # `:`). A quoted key (_quoted_key), also escaped in a JSON string, with a
    # quoted value, also the first of a list (`"Authorization": ["..."]`), or
    # a JSON number (`{"token":null}` keeps its null, and
    # `"token": 7@host.example` is the email rule's); a value opened with a
    # bare quote and not closed on its line is masked up to its first blank
    # or quote only, as a bare key's is. The label is group 1, captured by
    # _quoted_key's lookahead.
    (re.compile(_quoted_member(_CREDENTIAL_LABELS)), r"\1=[REDACTED]"),
]

# What a text must hold for each of the rules above to match, the ones written
# in lowercase looked for whatever their case: most texts hold none, and are
# spared the rule. None: always read. No marker the rules write holds one that
# would make a later rule match.
_LABEL_HINTS = ("pass", "pwd", "secret", "token", "key", "authorization")
_RULE_HINTS = (
    ("-----BEGIN",),
    ("://",),
    ("eyJ",),
    ("bearer",),
    ("authorization",),
    ("basic",),
    _LABEL_HINTS,
    None,
    ("://",),
    ("AKIA",),
    ("key",),
    ("@",),
    _LABEL_HINTS,
)


# The letters past ASCII that a pattern which ignores case takes for one of
# ASCII: the two Turkish ones for `i`, the long s, the Kelvin sign.
_ODD_LETTERS = re.compile("[\u0130\u0131\u017f\u212a]")


def _rules_for(text):
    """The rules of _REDACTIONS that can match in *text*, in their order: all
    of them when it holds one of the _ODD_LETTERS."""
    if not text.isascii() and _ODD_LETTERS.search(text):
        return _REDACTIONS
    lowered = text.lower()
    return [
        rule
        for rule, hints in zip(_REDACTIONS, _RULE_HINTS)
        if hints is None
        or any(hint in (lowered if hint.islower() else text) for hint in hints)
    ]


# Fingerprint masking: collapse volatile tokens so the same error template hashes
# to one fingerprint regardless of ids/numbers. Order: structured before numbers.
_MASKS = [
    (
        re.compile(
            r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
            r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
        ),
        "<UUID>",
    ),
    (re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b"), "<IP>"),
    # IPv6: >=3 colon-separated hex groups (a HH:MM:SS time has only 2 colons,
    # so it is not matched here; its digits collapse via the \d+ rule below).
    (re.compile(r"(?:[0-9a-fA-F]{1,4}:){3,}[0-9a-fA-F]{0,4}"), "<IP>"),
    (re.compile(r"0x[0-9a-fA-F]+"), "<HEX>"),
    (re.compile(r"\b[0-9a-fA-F]{16,}\b"), "<HEX>"),
    # base64 / opaque token: >=20 base64 chars containing at least one digit.
    # The digit lookahead skips long plain-letter identifiers (class names,
    # method paths) so distinct errors are not over-collapsed into one fp.
    (re.compile(r"(?=[A-Za-z0-9+/]*\d)[A-Za-z0-9+/]{20,}={0,2}"), "<B64>"),
    # Any digit run, even when glued to a unit (30s, 5ms), so the same error
    # template collapses to one fingerprint regardless of the number.
    (re.compile(r"\d+"), "<N>"),
]


# The most distinct passwords the connection strings of one text may hold for
# each to be searched in the rest of it: every one costs up to four searches
# of that text. The text is all of what redact() was given, several lines
# included (a stack trace, an API's error body). Far above what one message
# holds (a list of servers in one connection string is one password, the
# environment of a container a few); past it, the safe choice: the whole text
# is masked.
_MAX_URL_PASSWORDS = 64
# The most places of one text where they are found or searched again from, for
# the same reason and with the same choice past it.
_MAX_PASSWORD_PLACES = 10000
# From this length, a repeated password is masked inside a longer word too
# (`app_<password>`, `<password>%0A`).
_GLUED_PASSWORD_MIN = 8
# A host of a connection string, after its `@` or the comma of a list
# (`h1:5432,h2:5432`): a name, an IPv4 address, or an IPv6 one in its
# brackets, a zone included; then its port, and the comma before the next.
_HOST = re.compile(r"(\[[\w:.%\-]*\]|[\w.\-]*)(?::\d+)?(,?)")


def _spellings(password):
    """The forms a connection string's password can take elsewhere in a
    text: as written there, percent-decoded, and percent-encoded, whole or
    with the characters an URL may hold as they are."""
    plain = unquote(password)
    if len(plain) < 3 or plain in ("[REDACTED]", "REDACTED"):
        return set()
    encoded = {quote(plain, safe, errors="replace") for safe in ("", "$&+,;=")}
    return {password, plain} | encoded


def _fold_escapes(text):
    """*text* with its percent escapes in capitals: `%3a` is `%3A`."""
    return re.sub(r"%[0-9A-Fa-f]{2}", lambda match: match[0].upper(), text)


def _hosts(text, start):
    """The spans of the hosts of a connection string, the first at `start`."""
    comma = True
    while comma:
        host = _HOST.match(text, start)
        yield host.span(1)
        start, comma = host.end(), host[2]


def _stands_alone(text, start, end):
    """Whether text[start:end] is no part of a longer word."""
    if text[start].isalnum() and not _AT_WORD_START.match(text, start):
        return False
    glued = end < len(text) and text[end].isalnum()
    return not (glued and text[end - 1].isalnum())


def _occurrences(text, form):
    """Where `form` stands in `text`, and whether it is masked there. The next
    one is looked for after a masked one: of two that overlap, the first alone
    is masked."""
    start = text.find(form)
    while start >= 0:
        end = start + len(form)
        masked = len(form) >= _GLUED_PASSWORD_MIN or _stands_alone(text, start, end)
        yield start, end, masked
        start = text.find(form, end if masked else start + 1)


def _repeated_passwords(text):
    """The spans of `text` that repeat the password of one of its connection
    strings (an error can quote it alone, as the port or the host it took it
    for), itself included. A password holding a raw `@` is also read up to
    its first one, since either can end it. The scheme and the hosts of a
    connection string stay as they are, even when they are the same word as
    its password (`postgres://postgres:postgres@postgres/app`)."""
    seen, forms = set(), set()
    kept = bytearray(len(text))
    for match in _CONNECTION_STRING[0].finditer(text):
        scheme_end = text.index("://", match.start())
        for start, end in ((match.start(), scheme_end), *_hosts(text, match.end())):
            kept[start:end] = b"\1" * (end - start)
        for password in (match[2], match[2].partition("@")[0]):
            if password in seen:
                continue
            seen.add(password)
            if len(seen) > _MAX_URL_PASSWORDS:
                return [(0, len(text))]
            forms |= _spellings(password)
    spans, places = [], 0
    folded = _fold_escapes(text)
    for form in {_fold_escapes(form) for form in forms}:
        for start, end, masked in _occurrences(folded, form):
            places += 1
            if places > _MAX_PASSWORD_PLACES:
                return [(0, len(text))]
            if masked and kept.find(1, start, end) < 0:
                spans.append((start, end))
    return spans


def _quote_opens(text):
    """A function telling whether the quote at a place of `text` opens a value:
    those of its kind (the same quote behind as many backslashes) before it on
    its line close each other two by two, so it closes none. Asked from left
    to right, it reads each character once."""
    counts, at = {}, 0

    def opens(start):
        nonlocal at
        for match in _COUNTED_QUOTE.finditer(text, at, start):
            if match[0] in "\r\n":
                counts.clear()
            else:
                counts[match[0]] = counts.get(match[0], 0) + 1
        at = start
        return counts.get(_OPENING_QUOTE.match(text, start)[0], 0) % 2 == 0

    return opens


def _values(pattern, text, opens=None):
    """The spans of the values `pattern` reads, the blanks before each
    included, so that they read as one with the marker the generic rule leaves
    for the `>` of an arrow, and the closing quote left out: `password="x"`
    reads as it does with several words. `opens` (_quote_opens) tells whether
    the quote of each opens it: the text is read again from one that does
    not."""
    spans = []
    match = pattern.search(text)
    while match:
        start, after = match.span("value")
        if opens and not opens(start):
            after = start
        else:
            opening = _OPENING_QUOTE.match(text, start)[0]
            closed = opening and text.endswith(opening, start + len(opening), after)
            end = after - len(opening) if closed else after
            spans.append((match.start("gap"), end))
        match = pattern.search(text, after)
    return spans


def _more_values(text, pattern, opens=None):
    """The spans of the values of _MORE_ASSIGNMENT, each with the blanks before
    it, as _values gives them, the quoted ones as `pattern` and `opens` read
    them. The next assignment is looked for after a quoted value, but from the
    start of a bare one, which can hold it or only its label
    (`token=>{:password => "x y"}`); a run of bare characters is read once,
    whatever the assignments it holds, so this stays linear."""
    spans, run_end, alone, hidden_end = [], 0, False, 0
    match = _MORE_ASSIGNMENT.search(text)
    while match:
        start = after = match.end()
        if start < hidden_end and text[start] not in _VALUE_OPENERS:
            # inside a bare value, already masked up to its end
            match = _MORE_ASSIGNMENT.search(text, start)
            continue
        quoted = pattern.match(text, start)
        if quoted and (not opens or opens(start)):
            after = quoted.end()
            opening = _OPENING_QUOTE.match(text, start)[0]
            closed = text.endswith(opening, start + len(opening), after)
            spans.append((match.start("gap"), after - closed * len(opening)))
        elif not _NO_VALUE.match(text, start):
            scheme = _SCHEME.match(text, start)
            bare = scheme.end() if scheme else start
            if bare >= run_end:
                run = _BARE_VALUE.match(text, bare)
                run_end = run.end() if run else bare
                alone = bool(
                    run and (_CLOSED.search(run[0]) or _ALONE.match(text, run_end))
                )
            if max(bare, hidden_end) < run_end and (alone or not match["prompt"]):
                spans.append((match.start("gap"), run_end))
                hidden_end = run_end
        match = _MORE_ASSIGNMENT.search(text, after)
    return spans


# A private key in PEM: its first and last lines, and a line of its body.
_KEY_MARK = re.compile(r"-----(BEGIN|END) [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----")
_KEY_RUN = re.compile(r"\s*([A-Za-z0-9+/]++={0,2})")
# What ends a line of its body: the line's end, or a quote around the key. When
# nothing the logger writes comes first, a quote that closes one: the quote of
# `time="2026-12-29..."` opens a value.
_KEY_RUN_END = re.compile(r"\s*\Z|\\*[\"']")
_KEY_RUN_CLOSED = re.compile(r"\s*\Z|\\*[\"'](?=[\s,;|)\]}]|\Z)")
# A full line of a body, on its own or in a logger's line: 64, 70 or 76
# characters in base64, capitals and small letters, so no digest.
_KEY_FULL_RUN = (
    r"(?=[a-z0-9+/]*[A-Z])(?=[A-Z0-9+/]*[a-z])[A-Za-z0-9+/]{64,76}(?![A-Za-z0-9+/=])"
)
_KEY_FULL_LINE = re.compile(r"(?<![A-Za-z0-9+/])" + _KEY_FULL_RUN)
_KEY_FULL = 64
# A body on the line of its first line, each line end written `\\n` or a blank,
# after the headers an encrypted key has (`DEK-Info: ...`): its full lines and
# the shorter last one.
_LINE_END = r"(?:\s|\\++[nrt])++"
_KEY_REST = re.compile(
    rf"(?:{_LINE_END}[A-Za-z\-]++: [^\s\\]++)*+"
    rf"(?:{_LINE_END}[A-Za-z0-9+/]{{40,}}+={{0,2}})++"
    rf"(?:{_LINE_END}[A-Za-z0-9+/]++={{0,2}})?+"
)
# The last line of a body, right before the key's last line: a line end between
# them, or a blank when a full line of the body comes first (what a logger
# writes before a line is no body); looked for in so many characters before it.
_KEY_LAST_RUN = re.compile(
    r"(?:(?<![A-Za-z0-9+/\\])|(?<=\\[nr]))(?:[A-Za-z0-9+/]{40,}\s++[A-Za-z0-9+/]++"
    r"={0,2}\s++|[A-Za-z0-9+/]++={0,2}[^\S\r\n]*+(?:[\r\n]|\\++[nr])"
    rf"(?:{_LINE_END})?+)\Z"
)
_KEY_LAST_REACH = 200
# The last line of a body after a full one, from the line end between them,
# written `\\n`, in a text that holds neither end of the key; and that full line.
# What is public says so at its end.
_KEY_WRITTEN_END = re.compile(
    rf"\\(?<=[A-Za-z0-9+/]{{64}}\\)\\*+[nr](?:{_LINE_END})?+"
    r"(?P<last>[A-Za-z0-9+/]{1,63}+={0,2})(?=[^\S\r\n]*(?:[\r\n\\\"']|\Z))"
    rf"(?!{_LINE_END}-----END (?:CERTIFICATE|PUBLIC KEY))"
)
_KEY_FULL_BEFORE = re.compile(rf"(?:(?<![A-Za-z0-9+/\\])|(?<=\\[nr])){_KEY_FULL_RUN}\Z")
# A number, with the blanks that pad it (`[   9]`, `[  10]`).
_DIGITS = re.compile(r"(?<!\s)\s*+\d++")
# How many lines of one program are read for the rest of a key whose first line
# it wrote (4096 bits are 51 lines, and the program can write others between
# them), or after a full line of a body whose first line was not seen.
_KEY_LINES_MAX = 400
_KEY_LINES_AFTER_FULL = 5
# How many programs are followed at once, the oldest forgotten first, and the
# longest prefix, or end, of a logger's lines that is looked for.
_KEY_SOURCES_MAX = 256
_KEY_AROUND_MAX = 300
_JOURNAL_KEY_MAX = 64  # characters; less than a digest with its mark


class _Key(NamedTuple):
    """A key being written, a line of the log for each of its lines: what the
    logger writes before and after each (a time, a level), the numbers in it
    left out, as seen around its first line, then around its full lines (the
    first can hold a name too: `web | KEY=-----BEGIN`), the last four that
    differ; how many lines are still read, and whether its first line was
    seen."""

    arounds: tuple
    lines: int
    begun: bool


def _around(text):
    """What a logger writes before or after a key's line, cut at each number."""
    return _DIGITS.split(text) if len(text) <= _KEY_AROUND_MAX else [""]


def _past(line, at, around):
    """Where `around` (_around) ends in *line* when it stands at *at*, else -1."""
    for index, part in enumerate(around):
        if index:
            digits = _DIGITS.match(line, at)
            if not digits:
                return -1
            at = digits.end()
        if not line.startswith(part, at):
            return -1
        at += len(part)
    return at


def _key_run(line, key):
    """The span of the line of *key*'s body that *line* is, or None: alone, or
    with what its logger writes around it, which is looked for first."""
    for before, after in key.arounds:
        at = _past(line, 0, before)
        if at == len(line):  # all that comes before the key's last line
            return None
        run = _KEY_RUN.match(line, at) if at > 0 else None
        if run and (
            _KEY_RUN_END.match(line, run.end())
            or _past(line, run.end(), after) == len(line)
        ):
            return run.span(1)
    run = _KEY_RUN.match(line)
    if run and (
        _KEY_RUN_CLOSED.match(line, run.end())
        or any(_past(line, run.end(), after) == len(line) for _, after in key.arounds)
    ):
        return run.span(1)
    return None


def _key_lines(text, start, end, key):
    """The spans of the lines of a key in text[start:end], *key* being the one
    already begun, or None, and the key still being written at the end."""
    spans = []
    while start < end:
        stop = text.find("\n", start, end)
        stop = end if stop < 0 else stop
        if not key and stop - start < _KEY_FULL:
            start = stop + 1
            continue
        line = text[start:stop]
        run = _key_run(line, key) if key else None
        if run:
            spans.append((start + run[0], start + run[1]))
        if key:
            # a shorter line is the last of a body
            last = run and not key.begun and run[1] - run[0] < _KEY_FULL
            key = None if last or key.lines <= 1 else key._replace(lines=key.lines - 1)
        full = None if key and key.begun and run else _KEY_FULL_LINE.search(line)
        if full:
            before, _, after = line.partition(full[0])
            around = _around(before), _around(after)
            if key and key.begun:
                first, *others = key.arounds
                key = key._replace(arounds=(first, *others[-3:], around))
            else:
                key = _Key((around,), _KEY_LINES_AFTER_FULL, False)
        start = stop + 1
    return spans, key


def _key_spans(text, key=None):
    """The spans of the private keys of *text*, from the first line of each to
    its last, and the key still being written at its end. *key* is the one
    being written at its start."""
    marks = _KEY_MARK.finditer(text) if "PRIVATE KEY" in text else ()
    # `at`: where the lines still to read start. `opened`: where the first line
    # of a key ends, whose last line has not come.
    spans, at, opened = [], 0, 0
    for mark in marks:
        start, end = mark.span()
        if mark[1] == "BEGIN":
            spans += _key_lines(text, at, start, key)[0]
            stop = text.find("\n", end)
            stop = len(text) if stop < 0 else stop
            rest = _KEY_REST.match(text, end, stop)
            if rest:
                spans.append(rest.span())
            reach = _KEY_AROUND_MAX + 1
            since, until = max(0, start - reach), min(stop, end + reach)
            before = _around(text[since:start].rpartition("\n")[2])
            around = before, _around(text[end:until])
            key = _Key((around,), _KEY_LINES_MAX, True)
            at, opened = stop + 1, end
            continue
        if opened:
            spans.append((opened, start))
        else:
            spans += _key_lines(text, at, start, key)[0]
            last = _KEY_LAST_RUN.search(text, max(at, start - _KEY_LAST_REACH), start)
            if last:
                spans.append(last.span())
        key, at, opened = None, end, 0
    rest, key = _key_lines(text, at, len(text), key)
    return spans + rest, key


def _written_ends(text):
    """The spans of the last lines _KEY_WRITTEN_END reads, when they have the
    length of one: base64 writes four characters for three bytes, and the full
    lines of OpenSSH have 70."""
    spans = []
    for match in _KEY_WRITTEN_END.finditer(text):
        at, (start, end) = match.start(), match.span("last")
        full = _KEY_FULL_BEFORE.search(text, max(0, at - 76), at)
        width = len(full[0]) if full else 0
        if width and (width + end - start) % (2 if width == 70 else 4) == 0:
            spans.append((start, end))
    return spans


def journal_key(value):
    """A field of an entry, to be kept as a part of a key: a program can write
    megabytes in most of them, so a long one is told by its digest."""
    value = str(value)
    if len(value) <= _JOURNAL_KEY_MAX:
        return value
    data = value.encode("utf-8", errors="surrogatepass")
    return "sha256:" + hashlib.sha256(data).hexdigest()


def journal_source(entry):
    """Which program wrote an entry of the journal, for KeyLines: its PID and
    its container, or its name when the entry has neither."""
    known = entry.get("_PID"), entry.get("CONTAINER_ID")
    if known == (None, None):
        return (journal_key(entry.get("SYSLOG_IDENTIFIER")),)
    return tuple(map(journal_key, known))


class KeyLines:
    """Follows the private keys that programs write in a log, a line of the log
    for each line of the key: the last one, short, looks like any word."""

    def __init__(self):
        self._keys = {}

    def copy(self):
        """As it is now, whatever this one reads after."""
        other = KeyLines()
        other._keys = dict(self._keys)
        return other

    def hidden(self, source, text):
        """The spans of *text*, the next thing that *source* wrote, that are
        a private key's, for redact() and redact_excerpt()."""
        key = self._keys.pop(source, None)
        if not key and len(text) < _KEY_FULL and "-----" not in text:
            return []
        spans, key = _key_spans(text, key)
        if key:
            while len(self._keys) >= _KEY_SOURCES_MAX:
                del self._keys[next(iter(self._keys))]
            self._keys[source] = key
        return spans


# journald before systemd 235 cuts a line of a program's output at so many
# bytes and says nothing of it. It takes the blanks at both ends away.
OLD_LINE_BYTES = 2048
OLD_LINE_BLANKS = 128

# A line in several entries: how much of it is kept to read its next part with,
# what is always masked right before a cut, and how many are followed at once.
SEAM_KEPT = 8192
SEAM_MARGIN = 128
SEAMS_MAX = 256
# How many parts of a line an excerpt is read with: the next ones that it shows
# are masked whole.
PARTS_TOLD = 4
_SEPARATORS = " \t\r\n\"',{}[]"
# What a value under way may end with, to be read whole at the cut, and what
# the text then holds.
ENDS = (
    ("", ""),
    ('"', '"'),
    ("'", "'"),
    ('\\"', '\\"'),
    ("\\'", "\\'"),
    ("@h ", "://"),
)


def is_cut(fields, text, marked):
    """Whether the next entry goes on with the line of this one. *marked*: this
    systemd says so."""
    if fields.get("_LINE_BREAK") in ("line-max", "pid-change"):
        return True
    if fields.get("CONTAINER_PARTIAL_MESSAGE") == "true":
        return True
    if marked or fields.get("_TRANSPORT") != "stdout":
        return False
    # U+FFFD stands for the bytes of a character that was cut.
    size = len(text.encode("utf-8", errors="replace"))
    return OLD_LINE_BYTES - OLD_LINE_BLANKS <= size <= OLD_LINE_BYTES + 8


def journal_stream(fields):
    """What a line in several entries is told by."""
    if isinstance(fields.get("_STREAM_ID"), str):
        return (journal_key(fields["_STREAM_ID"]),)
    container = fields.get("CONTAINER_ID")
    if container is None:
        return (journal_key(fields.get("_PID")),)
    # What a container writes on its two outputs differs by this alone.
    return journal_key(container), journal_key(fields.get("PRIORITY"))


def goes_on(before, text):
    """The spans of *text* that are masked when it is read right after
    *before*. journald takes the blanks away on both sides of a cut."""
    spans = []
    for joined in (before, before + " "):
        hidden = redact_tracked(joined + text)[1]
        for at in sorted(at - len(joined) for at in hidden if at >= len(joined)):
            if spans and spans[-1][1] == at:
                spans[-1] = (spans[-1][0], at + 1)
            else:
                spans.append((at, at + 1))
    return spans


def left_open(before, text):
    """The span at the end of *text* that may be a part of what the next entry
    goes on with: the value under way, read as if it ended there, and the last
    word at least, with SEAM_MARGIN before."""
    joined = (before + text)[-SEAM_KEPT:]
    start = len(joined)
    for end in (end for end, held in ENDS if held in joined):
        hidden = redact_tracked(joined + end)[1]
        at = len(joined)
        while at and at - 1 in hidden:
            at -= 1
        start = min(start, at)
    start = max(0, min(start, len(joined) - SEAM_MARGIN))
    start = max(joined.rfind(char, 0, start) for char in _SEPARATORS) + 1
    if not start:  # one word, longer than what is kept
        return 0, len(text)
    return max(0, len(text) - len(joined) + start), len(text)


class _Before:
    """The texts of a line before one of its parts. The parts of a line share
    one list, which only grows, and each reads it up to its own place: a copy
    for each would take the square of their number."""

    __slots__ = ("_texts", "_count", "size")

    def __init__(self, texts=None, size=0):
        self._texts = [] if texts is None else texts
        self._count = len(self._texts)
        self.size = size

    def __iter__(self):
        return islice(self._texts, self._count)

    def __len__(self):
        return self._count

    def then(self, text):
        """What is before the next part. Asked once, of the last one."""
        self._texts.append(text)
        return _Before(self._texts, self.size + len(text))


class CutLines:
    """Follows what programs write in the journal: their private keys (KeyLines),
    and the lines that the journal holds in several entries, since journald cuts
    a long one, and so does the one who runs a container. Such a line is read as
    one text on both sides of each cut, and where nobody can say what was under
    way at the cut, all of its next part is masked. So is the part that makes it
    longer than SEAM_KEPT, whose start is out of sight at its end."""

    def __init__(self):
        self._keys = KeyLines()
        self._before = {}  # stream: its line so far (_Before), None: unknown

    def hidden(self, entry, message):
        """KeyLines.hidden() of an entry of journalctl's. *message* is its text,
        "" when there is none: journalctl gives none of over 4,096 bytes.

        A part of a line is one more span, (start, end, the texts before it,
        whether the line goes on): what it hides is told by redact_excerpt(),
        since few of them are shown and that takes some milliseconds."""
        # Of systemd 235 too: from then on, a cut is marked.
        is_open = is_cut(entry, message, "_STREAM_ID" in entry)
        stream = journal_stream(entry)
        before = self._before.pop(stream, _Before())
        if is_open:
            texts = None
            if before is not None and message:
                if before.size + len(message) > SEAM_KEPT:
                    before = None
                else:
                    texts = before.then(message)
            while len(self._before) >= SEAMS_MAX:
                del self._before[next(iter(self._before))]
            self._before[stream] = texts
        if not message:
            return []
        spans = self._keys.hidden(journal_source(entry), message)
        if before is None:
            return [(0, len(message))]
        if before or is_open:
            return [*spans, (0, len(message), before, is_open)]
        return spans


def _spans_told(text, parts, shown):
    """What the *parts* of lines that *text* holds hide in it. *shown*: the
    positions that can be seen. A part that has none there is not read, and no
    more than PARTS_TOLD are: reading one takes some milliseconds."""
    shown = sorted(shown)
    told, read = [], 0
    for start, end, texts, is_open in parts:
        is_seen = bisect_left(shown, start) < bisect_left(shown, end)
        # One that is all of *text* can hide the markers in it too.
        if not is_seen and (start, end) != (0, len(text)):
            continue
        read += 1
        if read > PARTS_TOLD:
            told.append((start, end))
            continue
        before, own, hidden = "".join(texts), text[start:end], []
        if is_open:
            hidden.append(left_open(before, own))
        if before:
            hidden += goes_on(before, own)
        told += [(a + start, b + start) for a, b in hidden]
    return told


def _hidden_spans(text):
    """What is masked of `text` besides what _REDACTIONS masks: the spans of
    its quoted values, of _more_values, of _MORE_KEYS, of the known tokens, of
    the repeated passwords and of the private keys. All are read on the text as
    it was given, so that no rule takes a part of one first, and none changes
    what a rule reads."""
    spans = [
        match.span()
        for match in _KNOWN_TOKEN.finditer(text)
        if not _WORDS.fullmatch(match[0])
    ]
    lowered = text.lower()
    labelled = any(hint in lowered for hint in _LABEL_HINTS)
    if not text.isascii() and _ODD_LETTERS.search(text):
        labelled = True
    if labelled and _QUOTED_ASSIGNMENT.search(text):
        spans += _values(_QUOTED_VALUE, text) + _values(_LOOSE_VALUE, text)
        if _ODD_START.search(text):
            spans += _values(_ODD_VALUE, text, _quote_opens(text))
    more = any(hint in lowered for hint in _MORE_HINTS)
    if more and _MORE_ASSIGNMENT.search(text):
        spans += _more_values(text, _MORE_QUOTED) + _more_values(text, _MORE_LOOSE)
        if _ODD_START.search(text):
            spans += _more_values(text, _MORE_ODD, _quote_opens(text))
    if (more or labelled) and _KEY_QUOTE.search(text):
        for pattern in (_MORE_KEYS, _MORE_WHOLE_KEYS) if more else ():
            spans += [match.span("value") for match in pattern.finditer(text)]
        spans += [match.span("value") for match in _LOOSE_KEYS.finditer(text)]
    if "://" in text:
        spans += _repeated_passwords(text)
    if "PRIVATE KEY" in text or "\n" in text:
        spans += _key_spans(text)[0]
    if "\\n" in text or "\\r" in text:
        spans += _written_ends(text)
    return spans


def redact(text, spans=None):
    """Best-effort secret/PII redaction on a single log line: what
    _REDACTIONS masks, _hidden_spans, and *spans* (KeyLines)."""
    spans = _hidden_spans(text) + (spans or [])
    if spans:
        return _redact_union(text, spans)[0]
    return _rules_alone(text)


def _rules_alone(text):
    """What _REDACTIONS leave of *text*."""
    for pattern, repl in _rules_for(text):
        text = pattern.sub(repl, text)
    return text


_GROUP_REFERENCE = re.compile(r"\\(\d)")
# What _redact_union knows of a character: shown, inside a span, a marker's.
_SHOWN, _HIDDEN, _MARKER = 0, 1, 2
_HIDDEN_RUN = re.compile(b"\1+")


def redact_excerpt(text, limit, spans=None, escaped=False):
    """The start of redact(text), at most *limit* characters: what _REDACTIONS
    leave, cut there, and only then the _hidden_spans masked. A value masked
    whole takes its place in the excerpt, so an excerpt ends at the same
    character of *text* whatever the spans hide.

    *spans* are masked too (CutLines). *escaped* counts a character as
    scrub.log_safe writes it."""
    parts = [span for span in spans or [] if len(span) > 2]
    spans = _hidden_spans(text) + [span for span in spans or [] if len(span) == 2]
    if not spans and not parts:
        return _rules_alone(text)[:limit]
    kept, origins = _ruled(text, limit, escaped)
    spans += _spans_told(text, parts, (at for at in origins if at >= 0))
    return _covered(text, spans, kept, origins)[0][:limit]


def _fitting(text, limit, escaped):
    """How many characters of *text* fit in *limit*, each counted as one, or,
    when *escaped*, as long as the backslash escape of one past ASCII."""
    if not escaped or text[:limit].isascii():
        return limit
    width = 0
    for index, char in enumerate(text[:limit]):
        width += len(char.encode("ascii", errors="backslashreplace"))
        if width > limit:
            return index
    return limit


def redact_tracked(text, spans=None):
    """redact(text), and the set of positions of *text* whose characters it
    drops, so a caller can hide the union of several readings of one text.

    redact() is this same reading: _redact_union, or, for a text with no
    _hidden_spans, _REDACTIONS alone, which _redact_union runs exactly as
    redact() does (tested). A character is dropped when it does not reach the
    text redact() returns, so what is dropped is exactly what it hides.

    *spans* are read in place of the _hidden_spans: none leaves what
    _REDACTIONS alone drop."""
    if spans is None:
        spans = _hidden_spans(text)
    shown, origins = _redact_union(text, spans)
    return shown, set(range(len(text))).difference(origins)


def _redact_union(text, spans):
    """*text* with the UNION of what _REDACTIONS and *spans* mask, and the
    positions in *text* of the characters it still shows: neither of the two
    shows what the other hides.

    The rules run exactly as in redact(), in its order, each on the text the
    previous ones left, but every character carries the position it came
    from in *text* (-1 for a marker's): a character a match consumes and its
    replacement does not carry over (through a \\1 or \\3 group reference,
    the only escapes a replacement here holds) is dropped; a callable
    replacement returns the match as it is (nothing dropped) or a literal
    (the whole match dropped). Then every character left that comes from
    inside a span is dropped too, a run of them read as [REDACTED], or as the
    marker it touches; one marker is all that is left of a text hidden
    whole.

    redact_excerpt cuts between the two steps, _ruled and _covered."""
    return _covered(text, spans, *_ruled(text))


def _ruled(text, limit=None, escaped=False):
    """What the rules leave of *text*, cut at redact_excerpt's *limit*, and the
    position in *text* of each of its characters."""
    # An array holds a position in 4 bytes, a list of integers in 36.
    origins = array("i", range(len(text)))
    for pattern, replacement in _rules_for(text):
        out, out_origins, at = [], array("i"), 0
        pieces = [] if callable(replacement) else _GROUP_REFERENCE.split(replacement)
        for match in pattern.finditer(text):
            begin, end = match.span()
            literal = replacement(match) if callable(replacement) else None
            if literal == match[0]:
                continue
            out.append(text[at:begin])
            out_origins.extend(origins[at:begin])
            for index, piece in enumerate(pieces or [literal]):
                if index % 2:
                    start, stop = match.span(int(piece))
                    out.append(text[start:stop])
                    out_origins.extend(origins[start:stop])
                else:
                    out.append(piece)
                    out_origins.extend(array("i", [-1]) * len(piece))
            at = end
        if at:
            out.append(text[at:])
            out_origins.extend(origins[at:])
            text, origins = "".join(out), out_origins
    if limit is not None:
        kept = _fitting(text, limit, escaped)
        text, origins = text[:kept], origins[:kept]
    return text, origins


def _covered(whole, spans, text, origins):
    """*text* and *origins*, which _ruled made of *whole*, without what the
    *spans* of *whole* hide."""
    if whole and (0, len(whole)) in spans:
        return "[REDACTED]", []
    # One more item than positions: the one a marker's -1 reads.
    states = bytearray(len(whole)) + bytes([_MARKER])
    painted = 0
    for start, end in sorted(spans):
        # each position once, however many spans hold it
        start, end = max(start, painted), min(end, len(whole))
        painted = max(end, painted)
        states[start:end] = bytes([_HIDDEN]) * (end - start)
    found = bytes(map(states.__getitem__, origins))
    shown, at = [], 0
    for run in _HIDDEN_RUN.finditer(found):
        start, end = run.span()
        shown.append(text[at:start])
        # A replacement ends with its marker, but for the `@` it carries over.
        marked = start and found[start - 1] == _MARKER
        if not marked and not text.startswith("[REDACTED", end):
            shown.append("[REDACTED]")
        at = end
    shown.append(text[at:])
    return "".join(shown), compress(origins, map(_SHOWN.__eq__, found))


def fingerprint(message):
    """Stable fingerprint of an error template.

    _REDACTIONS first, then mask volatile tokens, then hash. The rules collapse
    per-occurrence secrets/PII (emails, tokens, opaque blobs) to constant markers,
    so the same error template with different secret values fingerprints
    identically instead of fragmenting recurrence/top-N counts (which matters most
    during an incident, when those values churn). Without the _hidden_spans:
    which lines count as one, and so which make the top-N, does not depend on
    them, and a line keeps the fingerprint the server knows it by. A value that
    only those spans hide is hashed with the rest of the line: 12 characters of
    the SHA-256 are returned.
    """
    masked = _rules_alone(message)
    for pattern, repl in _MASKS:
        masked = pattern.sub(repl, masked)
    return hashlib.sha256(masked.encode("utf-8")).hexdigest()[:12]


def severity_from_priority(priority):
    """Map a journald PRIORITY (0-7, may be a string) to error/warn/info."""
    try:
        p = int(priority)
    except (TypeError, ValueError):
        return "info"
    if p <= 3:
        return "error"
    if p == 4:
        return "warn"
    return "info"


def build_digest(entries):
    """Turn journal entries into the enriched digest. Returns (digest, truncated)."""
    counts = {"error": 0, "warn": 0, "info": 0}
    groups = {}
    order = []
    # Per-call memo: fingerprint() runs ~15 regex passes per message, and log
    # storms repeat the same line thousands of times in one window. Keyed by
    # the raw message, so identical lines pay the regex cost once per call.
    fp_memo = {}
    for e in entries:
        sev = severity_from_priority(e.get("priority"))
        counts[sev] += 1
        message = e.get("message") or ""
        fp = fp_memo.get(message)
        if fp is None:
            fp = fingerprint(message)
            fp_memo[message] = fp
        group = groups.get(fp)
        if group is None:
            groups[fp] = {"count": 1, "severity": sev, "message": message}
            groups[fp]["hidden"] = e.get("hidden")
            order.append(fp)
        else:
            group["count"] += 1
            if SEVERITY_RANK[sev] > SEVERITY_RANK[group["severity"]]:
                group["severity"] = sev
    ranked = sorted(order, key=lambda fp: groups[fp]["count"], reverse=True)
    truncated = len(ranked) > _MAX_FINGERPRINTS
    fingerprints = [
        {
            "fp": fp,
            "count": groups[fp]["count"],
            "severity": groups[fp]["severity"],
            "excerpt": redact_excerpt(
                groups[fp]["message"], MAX_EXCERPT, groups[fp]["hidden"]
            ),
        }
        for fp in ranked[:_MAX_FINGERPRINTS]
    ]
    return {"counts": counts, "fingerprints": fingerprints}, truncated


def _since_arg(since):
    """journalctl --since value: epoch seconds become @<epoch>, else passed through."""
    if isinstance(since, bool):
        return None
    if isinstance(since, (int, float)):
        return f"@{int(since)}"
    if isinstance(since, str) and since:
        return since
    return None


# Multiline assembly (E3): stdout-captured services log stack traces one line
# per journal entry, so without assembly one crash fans out into N fingerprints
# (inflated counts, diluted top-N, false "new errors"). Group continuation
# lines with the entry that started them BEFORE fingerprinting. Conservative,
# promtail-style heuristics: indented lines and known chain markers continue a
# group; a Python traceback header additionally absorbs its final unindented
# exception line. Native journal-protocol apps (multiline in one MESSAGE) are
# unaffected.
_MAX_ASSEMBLED_LINES = 50  # cap text growth per group; grouping continues past it
_TRACEBACK_HEADER = "Traceback (most recent call last):"
_CONTINUATION_PREFIXES = (
    "Caused by:",  # Java chained exceptions
    "Suppressed:",  # Java try-with-resources
    "During handling of the above exception",  # Python chained exceptions
)


def _is_continuation(message):
    return message.startswith((" ", "\t")) or message.startswith(_CONTINUATION_PREFIXES)


class Assembler:
    """Groups line-per-entry stack traces into single logical entries, as they
    come.

    Entries and groups have the same {priority, message, hidden} shape (hidden:
    the spans of the message that CutLines says, if any); a group keeps
    the worst severity seen across its lines and joins messages with newlines
    (text capped at _MAX_ASSEMBLED_LINES; grouping itself never stops, so an
    oversized trace still yields ONE entry with a deterministic fingerprint).
    """

    def __init__(self):
        self.group = None  # the one under way
        self._lines = 0
        self._open_traceback = False  # awaiting the final unindented exception line

    def add(self, e):
        """Returns the group that *e* ends, None when it is a part of it."""
        message, hidden = e.get("message") or "", e.get("hidden")
        group = self.group
        if group is not None:
            cont = _is_continuation(message)
            terminator = self._open_traceback and not cont
            if cont or terminator:
                if self._lines < _MAX_ASSEMBLED_LINES:
                    if hidden:
                        shift = len(group["message"]) + 1
                        group.setdefault("hidden", [])
                        for start, end, *part in hidden:
                            span = (start + shift, end + shift, *part)
                            group["hidden"].append(span)
                    group["message"] = group["message"] + "\n" + message
                self._lines += 1
                new_sev = severity_from_priority(e.get("priority"))
                if (
                    SEVERITY_RANK[new_sev]
                    > SEVERITY_RANK[severity_from_priority(group.get("priority"))]
                ):
                    group["priority"] = e.get("priority")
                if terminator:
                    self._open_traceback = False
                return None
        self.group = {"priority": e.get("priority"), "message": message}
        if hidden:
            self.group["hidden"] = list(hidden)
        self._lines = 1
        self._open_traceback = message.startswith(_TRACEBACK_HEADER)
        return group


def assemble_multiline(entries):
    """The groups of *entries*, in their order (Assembler)."""
    assembler = Assembler()
    groups = [assembler.add(e) for e in entries] + [assembler.group]
    return [group for group in groups if group is not None]


def entry_message(entry):
    """The text of an entry of journalctl's, "" when it has none to read."""
    message = entry.get("MESSAGE")
    if isinstance(message, list):
        # journald emits non-UTF8 payloads as byte arrays; decode them (same
        # handling as the systemd collector's journal tail) rather than
        # dropping the entry.
        try:
            message = bytes(message).decode("utf-8", errors="replace")
        except (TypeError, ValueError):
            return ""
    return message if isinstance(message, str) else ""


def json_entry(line):
    try:
        entry = json.loads(line)
    except (ValueError, TypeError):
        return None
    return entry if isinstance(entry, dict) else None


def _capture_entries(unit, since, lines, timeout=_CAPTURE_TIMEOUT):
    """The last *lines* lines that *unit* wrote since *since*, in their order,
    traces put together. Returns (entries, None), or (entries, how many lines
    they are) when older ones were left out; None when it cannot be read."""
    # Last line of defence for the operator's local allowlist. Its caller
    # already filters, so reaching this is either a new code path or a bug --
    # and this is the one place a capture spawns journalctl, so enforcing here
    # means that none can read a journal the host owner did not allow.
    if not journal_policy.unit_allowed(unit):
        log(f"journal allowlist: refusing to read {unit!r}", "debug")
        return None
    # Clamp lines to a hard agent ceiling: `lines` is backend-supplied and the
    # slice is held in RAM, so an unbounded value is an OOM DoS. One that is no
    # number of lines falls back to the default rather than raising.
    try:
        capped_lines = min(int(lines), _MAX_CAPTURE_LINES)
    except (TypeError, ValueError):
        capped_lines = _DEFAULT_LINES
    if capped_lines < 1:
        capped_lines = _DEFAULT_LINES
    # From the last line back, and left once there are enough. Not by -n, whose
    # lines are not the same ones in each systemd: with --since, the first of
    # the window (252) or the last (254); with -r too, neither (219, 237).
    args = ["-r", "-u", str(unit)]
    since_arg = _since_arg(since)
    if since_arg is not None:
        args += ["--since", since_arg]
    most = capped_lines + _LINES_BEFORE + 1
    try:
        with closing(_journalctl.lines(args, time.monotonic() + timeout)) as given:
            read = list(islice(given, most))
    except OutOfTime:
        log(f"journalctl capture timed out for {unit!r}", "error")
        return None
    except Exception as e:
        log(f"journalctl capture failed for {unit!r}: {e}", "error")
        return None
    entries = []
    followed = CutLines()
    for line in reversed(read):
        obj = json_entry(line)
        if obj is None:
            continue
        message = entry_message(obj)
        # Before the assembly: a key is written by one program, a line an entry.
        hidden = followed.hidden(obj, message)
        if not message:
            continue
        entry = {"priority": obj.get("PRIORITY"), "message": message}
        if hidden:
            entry["hidden"] = hidden
        entries.append(entry)
    first = _first_kept(entries, len(entries) - capped_lines)
    kept = entries[first:]
    # Multiline assembly BEFORE any fingerprinting.
    is_cut = first > 0 or len(read) == most
    return assemble_multiline(kept), len(kept) if is_cut else None


def _first_kept(entries, at):
    """Where the trace begins that the entry *at* is a part of, *at* for one
    that begins there: a piece of a trace would be another error. Of one that
    begins more than _TRACE_BEFORE before, the piece from there."""
    at = max(at, 0)
    first = max(at - _TRACE_BEFORE, 0)
    assembler = Assembler()
    for n, entry in enumerate(entries[first : at + 1], first):
        if assembler.add(entry) is not None:
            first = n
    return first


def build_capture_bundle(job, _entries_fn=_capture_entries):
    """Build the /logs bundle for one capture job, or None to skip.

    Returns None only on capture FAILURE (timeout/error), so the backend re-issues
    after expiry. An empty journal window still returns a bundle (with an empty
    digest) so the capture_id ack closes the loop.
    """
    unit = job.get("unit")
    read = _entries_fn(unit, job.get("since"), job.get("lines") or _DEFAULT_LINES)
    if read is None:
        log(f"build_capture_bundle: capture failed for {unit!r}, no bundle", "error")
        return None
    entries, last_lines = read
    digest, truncated = build_digest(entries)
    if last_lines is not None:
        # The window had more lines: the digest is of the last ones alone.
        digest["last_lines"] = last_lines
    return {
        "capture_id": job.get("capture_id"),
        "unit": unit,
        "since": job.get("since"),
        "posture": "digest",
        "truncated": truncated,
        "redaction": {
            "version": REDACTION_VERSION,
            "applied": True,
            "best_effort": True,
        },
        "digest": digest,
        "raw": None,
    }
