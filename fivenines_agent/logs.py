"""Incident log capture (Brique A): retroactive journald slice -> enriched digest.

The LogUploader thread calls build_capture_bundle(job) per capture command. It
runs a bounded `journalctl` slice (WITH a subprocess timeout - a wedged journalctl
would otherwise hang the worker - and get_clean_env() to avoid the PyInstaller
LD_LIBRARY_PATH conflicts), then turns it into an LLM-oriented enriched digest:
per-severity counts plus, per error fingerprint, a redacted representative excerpt.

V1 posture is "digest": raw lines never leave the box, only redacted excerpts.
Raw opt-in is a follow-up. Redaction is best-effort (it will miss novel secret
formats); the digest default is the mitigation.

    journalctl -u <unit> --since @<epoch> -o json   (timeout, clean env)
          |  entries [{priority, message}]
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
import subprocess
import time

from fivenines_agent import journal_policy
from fivenines_agent.debug import log
from fivenines_agent.subprocess_utils import get_clean_env

_CAPTURE_TIMEOUT = 30  # seconds; matches packages.py (timeout-the-data-path)
_DEFAULT_LINES = 1000
# Hard agent-side ceiling on captured lines, independent of the backend-supplied
# `lines`. journalctl buffers the whole slice in RAM before any digest
# truncation, so an unbounded backend value (a huge -n over an ancient --since)
# would be a one-request OOM. The backend is trusted-but-verify: enforce our own
# resource bound regardless of what it asks for.
_MAX_CAPTURE_LINES = 10000
_MAX_FINGERPRINTS = 50
_MAX_EXCERPT = 500
REDACTION_VERSION = 1

_SEVERITY_RANK = {"info": 0, "warn": 1, "error": 2}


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
_QUOTED_KEY = (
    r"(?=("
    + _LABEL_PREFIX
    + r"(?:"
    + _CREDENTIAL_LABELS
    + r"))\b\\*[\"']"
    + _BLANKS
    + r"[=:])(?<=[{,\s\\][\"'])"
    + _KEY_CONTEXT
    + r"\1\\*[\"']"
    + _BLANKS
    + "[=:]"
    + _BLANKS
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


def _rest_of_value(quote, other=""):
    """Regex for the value in `quote` of a quoted key, opened with a bare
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
    after a quote), so it stays linear."""
    q, o = quote, other
    plain = rf"[^{q}{o}\\\r\n=:]*"
    escape = rf"\\+(?-i:[^\\{o}\r\nnr])"
    return rf"{plain}(?:(?:{_NOT_AN_ASSIGNMENT}|{escape}){plain})*{q}" + _value_end(q)


def _escaped_value(quote, run, other=""):
    """Regex for a value opened with a run of N backslashes and `quote`, N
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
    (any depth allowed, ever deeper reads rescanned the same text)."""
    q, o = quote, other
    closing = rf"(?:(?P={run})(?P={run})\\\\)*(?P={run}){q}"
    shallow = rf"(?!(?P={run}))\\*{q}"
    # an encoded `n`, `r` or `t` of the value's own depth: (N + 1) / 2
    # backslashes, 1, 2 or 4 (a longer run holds a literal backslash)
    line = rf"(?({run}_7)\\{{4}}|(?({run}_3)\\{{2}}|\\))"
    plain = rf"[^{q}{o}\\\r\n=:]*"
    return (
        rf"(?P<{run}>(?P<{run}_7>\\{{7}})|(?P<{run}_3>\\{{3}})|\\){q}"
        rf"(?=[A-Za-z0-9])(?:{plain}(?:(?:{_NOT_AN_ASSIGNMENT}"
        rf"|(?!{closing})(?!{shallow})\\+(?:{q}|(?!(?-i:[\\{o}\r\nnr])))){plain})*"
        rf"{closing}(?=[\s,;|)}}\]\"']|(?!(?P={run}))\\+[\"']|{line}(?-i:[nrt])|\Z)"
        rf"|[^\s\"'\\]*)"
    )


# password inside a connection string scheme://[user]:pass@host (read twice,
# see _REDACTIONS)
_CONNECTION_STRING = (
    re.compile(r"\b(\w+://[^:@\s/]*:)[^\s/]+(@)"),
    r"\1[REDACTED]\2",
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
    # `:`). A quoted key (_QUOTED_KEY), also escaped in a JSON string, with a
    # quoted value, also the first of a list (`"Authorization": ["..."]`), or
    # a JSON number (`{"token":null}` keeps its null, and
    # `"token": 7@host.example` is the email rule's); a value opened with a
    # bare quote and not closed on its line is masked up to its first blank
    # or quote only, as a bare key's is. The label is group 1, captured by
    # _QUOTED_KEY's lookahead.
    (
        re.compile(
            r"(?i)(?<=[{,\s\\][\"'])"
            + _QUOTED_KEY
            + r"(?:\[\s*)?(?:\"(?:"
            + _rest_of_value('"', "'")
            + r"|[^\s\"']*)|'(?:"
            + _rest_of_value("'", '"')
            + r"|[^\s\"']*)|"
            + _escaped_value('"', "key_dq", "'")
            + "|"
            + _escaped_value("'", "key_sq", '"')
            + r"|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?(?![\w.@%+-]))"
        ),
        r"\1=[REDACTED]",
    ),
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


def redact(text):
    """Best-effort secret/PII redaction on a single log line."""
    for pattern, repl in _REDACTIONS:
        text = pattern.sub(repl, text)
    return text


_GROUP_REFERENCE = re.compile(r"\\(\d)")


def redact_tracked(text):
    """redact(text), and the set of positions of *text* whose characters it
    drops, so a caller can hide the union of several readings of one text.

    The rules run exactly as in redact(), in its order, each on the text the
    previous ones left, but every character carries the position it came
    from in *text* (None for a marker's): a character a match consumes and
    its replacement does not carry over (through a \\1 or \\2 group
    reference, the only escapes a replacement here holds) is dropped; a
    callable replacement returns the match as it is (nothing dropped) or a
    literal (the whole match dropped). The rewritten text equals redact(text) (tested), so what is dropped is
    exactly what redact() hides."""
    origins = list(range(len(text)))
    dropped = set()
    for pattern, replacement in _REDACTIONS:
        out, out_origins, at = [], [], 0
        for match in pattern.finditer(text):
            begin = match.start()
            out.append(text[at:begin])
            out_origins.extend(origins[at:begin])
            if callable(replacement):
                literal = replacement(match)
                at = match.end()
                if literal == match.group(0):
                    out.append(literal)
                    out_origins.extend(origins[begin:at])
                    continue
                pieces = [literal]
            else:
                pieces = _GROUP_REFERENCE.split(replacement)
            kept = set()
            for index, piece in enumerate(pieces):
                if not index % 2:
                    out.append(piece)
                    out_origins.extend([None] * len(piece))
                    continue
                start, end = match.span(int(piece))
                if start >= 0:
                    out.append(text[start:end])
                    out_origins.extend(origins[start:end])
                    kept.update(range(start, end))
            dropped.update(
                origins[index]
                for index in range(match.start(), match.end())
                if index not in kept and origins[index] is not None
            )
            at = match.end()
        out.append(text[at:])
        out_origins.extend(origins[at:])
        text, origins = "".join(out), out_origins
    return text, dropped


def fingerprint(message):
    """Stable fingerprint of an error template.

    Redact FIRST, then mask volatile tokens, then hash. Redacting first collapses
    per-occurrence secrets/PII (emails, tokens, opaque blobs) to constant markers,
    so the same error template with different secret values fingerprints
    identically instead of fragmenting recurrence/top-N counts (which matters most
    during an incident, when those values churn).
    """
    masked = redact(message)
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
            order.append(fp)
        else:
            group["count"] += 1
            if _SEVERITY_RANK[sev] > _SEVERITY_RANK[group["severity"]]:
                group["severity"] = sev
    ranked = sorted(order, key=lambda fp: groups[fp]["count"], reverse=True)
    truncated = len(ranked) > _MAX_FINGERPRINTS
    fingerprints = [
        {
            "fp": fp,
            "count": groups[fp]["count"],
            "severity": groups[fp]["severity"],
            "excerpt": redact(groups[fp]["message"])[:_MAX_EXCERPT],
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


def assemble_multiline(entries):
    """Group line-per-entry stack traces into single logical entries.

    Returns entries in the same {priority, message} shape; a group keeps the
    worst severity seen across its lines and joins messages with newlines
    (text capped at _MAX_ASSEMBLED_LINES; grouping itself never stops, so an
    oversized trace still yields ONE entry with a deterministic fingerprint).
    """
    assembled = []
    line_counts = []
    open_traceback = False  # awaiting the final unindented exception line
    for e in entries:
        message = e.get("message") or ""
        if assembled:
            cont = _is_continuation(message)
            terminator = open_traceback and not cont
            if cont or terminator:
                group = assembled[-1]
                if line_counts[-1] < _MAX_ASSEMBLED_LINES:
                    group["message"] = group["message"] + "\n" + message
                line_counts[-1] += 1
                new_sev = severity_from_priority(e.get("priority"))
                if (
                    _SEVERITY_RANK[new_sev]
                    > _SEVERITY_RANK[severity_from_priority(group.get("priority"))]
                ):
                    group["priority"] = e.get("priority")
                if terminator:
                    open_traceback = False
                continue
        assembled.append({"priority": e.get("priority"), "message": message})
        line_counts.append(1)
        open_traceback = message.startswith(_TRACEBACK_HEADER)
    return assembled


def _capture_entries(unit, since, lines, timeout=_CAPTURE_TIMEOUT):
    """Run a bounded journalctl slice. Returns a list of entries on success
    (possibly empty), or None on failure (timeout / non-zero exit / error)."""
    # Last line of defence for the operator's local allowlist. Both callers
    # (signals and capture) already filter, so reaching this is either a new
    # code path or a bug -- and this is the one place journalctl is actually
    # spawned, so enforcing here means no future path can read a journal the
    # host owner did not allow.
    if not journal_policy.unit_allowed(unit):
        log(f"journal allowlist: refusing to read {unit!r}", "debug")
        return None
    # Clamp lines to a hard agent ceiling: `lines` is backend-supplied and
    # journalctl buffers the whole slice in RAM, so an unbounded value is an OOM
    # DoS. A non-numeric value falls back to the default rather than raising.
    try:
        capped_lines = min(int(lines), _MAX_CAPTURE_LINES)
    except (TypeError, ValueError):
        capped_lines = _DEFAULT_LINES
    cmd = ["journalctl", "-u", str(unit), "-o", "json", "-n", str(capped_lines)]
    since_arg = _since_arg(since)
    if since_arg is not None:
        cmd += ["--since", since_arg]
    try:
        result = subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout, env=get_clean_env()
        )
    except subprocess.TimeoutExpired:
        log(f"journalctl capture timed out for {unit!r}", "error")
        return None
    except Exception as e:
        log(f"journalctl capture failed for {unit!r}: {e}", "error")
        return None
    if result.returncode != 0:
        log(f"journalctl capture rc={result.returncode}: {result.stderr}", "error")
        return None
    entries = []
    for line in result.stdout.splitlines():
        if not line.strip():
            continue
        try:
            obj = json.loads(line)
        except (ValueError, TypeError):
            continue
        if not isinstance(obj, dict):
            continue
        message = obj.get("MESSAGE")
        if isinstance(message, list):
            # journald emits non-UTF8 payloads as byte arrays; decode them
            # (same handling as the systemd collector's journal tail) rather
            # than dropping the entry.
            try:
                message = bytes(message).decode("utf-8", errors="replace")
            except (TypeError, ValueError):
                continue
        if not isinstance(message, str) or not message:
            continue
        entries.append({"priority": obj.get("PRIORITY"), "message": message})
    # Single-source multiline assembly BEFORE any fingerprinting: both consumers
    # (Brique C signals and Brique A capture digests) read this seam.
    return assemble_multiline(entries)


def build_capture_bundle(job, _entries_fn=_capture_entries):
    """Build the /logs bundle for one capture job, or None to skip.

    Returns None only on capture FAILURE (timeout/error), so the backend re-issues
    after expiry. An empty journal window still returns a bundle (with an empty
    digest) so the capture_id ack closes the loop.
    """
    unit = job.get("unit")
    entries = _entries_fn(unit, job.get("since"), job.get("lines") or _DEFAULT_LINES)
    if entries is None:
        log(f"build_capture_bundle: capture failed for {unit!r}, no bundle", "error")
        return None
    digest, truncated = build_digest(entries)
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


# --- Brique C: continuous per-tick log signals (error/warn rate + fingerprints) ---

_SIGNAL_LINES = 5000  # upper bound of journal entries scanned per unit per tick
_SIGNAL_TIMEOUT = 5  # signals scan a small window; short timeout avoids the
# watchdog risk of N units x 30s on the collection loop at a low incident interval.
_DEFAULT_WINDOW_S = 60  # signal window fallback when the backend sends no/invalid value
# Hard cap on units scanned for signals per tick. Each unit runs one journalctl
# (up to _SIGNAL_TIMEOUT) sequentially on the main collection loop, so an
# oversized backend allowlist could exceed WatchdogSec (90s) and self-trigger a
# restart loop. _MAX_SIGNAL_UNITS x _SIGNAL_TIMEOUT stays well under the watchdog.
_MAX_SIGNAL_UNITS = 12
_TOP_FINGERPRINTS = 20


def _signals_for_unit(entries):
    """error/warn rate + top redacted fingerprints for one unit's window."""
    counts = {"error": 0, "warn": 0}
    groups = {}
    order = []
    # Same per-call fingerprint memo as build_digest (repeated lines dominate
    # exactly the windows this collector exists to flag).
    fp_memo = {}
    for e in entries:
        sev = severity_from_priority(e.get("priority"))
        if sev not in counts:
            continue  # signals track error/warn only; info is dropped for size
        counts[sev] += 1
        message = e.get("message") or ""
        fp = fp_memo.get(message)
        if fp is None:
            fp = fingerprint(message)
            fp_memo[message] = fp
        group = groups.get(fp)
        if group is None:
            groups[fp] = {"count": 1, "severity": sev, "message": message}
            order.append(fp)
        else:
            group["count"] += 1
            if _SEVERITY_RANK[sev] > _SEVERITY_RANK[group["severity"]]:
                group["severity"] = sev
    ranked = sorted(order, key=lambda fp: groups[fp]["count"], reverse=True)
    return {
        "error_rate": counts["error"],
        "warn_rate": counts["warn"],
        "fingerprints": [
            {
                "fp": fp,
                "count": groups[fp]["count"],
                "severity": groups[fp]["severity"],
                "sample": redact(groups[fp]["message"])[:_MAX_EXCERPT],
            }
            for fp in ranked[:_TOP_FINGERPRINTS]
        ],
    }


_signal_units_capped_warned = False


def _warn_units_capped_once(total):
    global _signal_units_capped_warned
    if not _signal_units_capped_warned:
        log(
            f"log signals: allowlist has {total} units, scanning only the first "
            f"{_MAX_SIGNAL_UNITS}/tick to stay under the systemd watchdog",
            "error",
        )
        _signal_units_capped_warned = True


def collect_log_signals(
    units=None,
    signal_interval_s=None,
    enabled=True,
    _entries_fn=_capture_entries,
    _now=time.time,
    **kwargs,
):
    """Brique C: per-tick, per-unit error/warn rates + top fingerprints.

    Stateless on purpose: it reports the fingerprints + counts for the last
    window; the backend derives new-vs-recurring from its own cross-tick history
    (the agent stays dumb). Each unit is isolated so one bad unit never blanks the
    others (registry-collector-needs-per-item-isolation).
    """
    window = signal_interval_s
    if isinstance(window, bool) or not isinstance(window, (int, float)) or window <= 0:
        window = _DEFAULT_WINDOW_S
    if not enabled:
        return {"window_s": window, "units": {}}
    since = int(_now()) - int(window)
    result = {"window_s": window, "units": {}}
    # The server's allowlist intersected with the host's own (absent by
    # default, in which case this is a pass-through).
    all_units, refused_units = journal_policy.filter_units(units or [])
    if refused_units:
        # Surfaced, not silently dropped: {"units": {}} is byte-identical to
        # "every unit was healthy this window", so a local refusal that only
        # showed up in the agent's own journal would read as a clean bill on
        # the dashboard and could false-resolve an open incident.
        result["refused_units"] = sorted(str(u) for u in refused_units)
    if len(all_units) > _MAX_SIGNAL_UNITS:
        _warn_units_capped_once(len(all_units))
    for unit in all_units[:_MAX_SIGNAL_UNITS]:
        try:
            entries = _entries_fn(unit, since, _SIGNAL_LINES, _SIGNAL_TIMEOUT)
            if entries is None:
                continue  # capture failed for this unit; skip, others still run
            result["units"][unit] = _signals_for_unit(entries)
        except Exception as e:
            log(f"log signals failed for {unit!r}: {e}", "error")
    return result
