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


# The labels of the generic secret assignment, and what may stand between a
# label and its value: blanks (also the escaped \t \n \r of a nested JSON
# document, when no letter follows), then `=` or `:`.
_CREDENTIAL_LABELS = (
    r"password|passwd|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|"
    r"authorization"
)
_BLANKS = r"(?:\s|\\+[tnr](?!\w))*"
# A key in quotes: its opening quote right before the label (so
# `"unexpected token": ...` is no key), its closing quote behind any
# backslashes (JSON quoted once or more).
_QUOTED_KEY = r"(?<=[\"'])(?:" + _CREDENTIAL_LABELS + r")\b\\*[\"']"
_BARE_KEY = r"(?:" + _CREDENTIAL_LABELS + r")\b"
_ANY_KEY = r"\b(?:" + _QUOTED_KEY + "|" + _BARE_KEY + ")" + _BLANKS + "[=:]" + _BLANKS
_LABEL_SEPARATOR = r"(?:\\*[\"'])?" + _BLANKS + "[=:]" + _BLANKS
# After a bare key, a quote opens a value only when a letter, a digit or a
# backslash (not an escaped \t \n \r) follows it. Any other quote may close
# a string around the label (`msg="missing password:" error=EIO`,
# `input("Password:")`, `Expected "token:". Got ...`,
# `ValueError("Password:"+ reason)`, `"missing password:"-> error`), and read
# as an opening quote it would take the rest of the text with it; the
# generic rule reads it as before. After a quoted key a quote always opens
# one.
_OPENS = r"(?!\\[tnr])(?=[A-Za-z0-9\\])"
# An opening quote after a bare key, behind any backslashes: the generic
# rule leaves such a value to the quoted rule, which reads it whole.
_OPENER = r"\\*[\"']" + _OPENS
# Every value stops before a key whose value the quoted rule reads, so no rule
# takes a label another still has to read. A quoted value stops only before
# one whose value can close it: opening with its own quote (or, in single
# quotes, with `"'`, which the generic rule reads as one opening).
_NEXT_CREDENTIAL = "(?=" + _ANY_KEY + _OPENER + ")"
_NEXT_IN_QUOTES = {
    '"': "(?=" + _ANY_KEY + r'\\*"' + _OPENS + ")",
    "'": "(?=" + _ANY_KEY + r"\\*\"?'" + _OPENS + ")",
}
# A value after a bare key, which also ends at the other quote, stops before
# a key whose value opens with either.
_NEXT_IN_EITHER = "(?=" + _ANY_KEY + r"\\*(?:[\"']|\"')" + _OPENS + ")"


def _quoted_value(quote, run, opens="", other=""):
    """Regex for a value in `quote`, read WHOLE: spaces and escaped quotes
    included, up to its closing quote, the next key whose value opens with
    a quote that can close it (`_NEXT_IN_QUOTES`), the text's end, or
    `other`, a quote that then also ends it, before any backslashes: after a
    bare key a value may sit inside a string in the other quote
    (`{"msg":"token='cut...","error":"EIO"}`), where the generic rule ended it
    at that quote too; it then stops before a key whose value opens with
    either quote (`_NEXT_IN_EITHER`). `opens` is what must follow the opening
    quote.

    Opened with a bare quote, it closes on a bare quote that no backslash
    precedes: a run of backslashes and the character after it, a quote or a
    newline included, is read as one escape whatever the run's length, since
    a value written twice with different escapes (a JSON document inside a
    Python repr: `\\\\"`) cannot be told from a literal backslash; that
    over-redaction is the safe side. An escape never takes the first letter
    of the next key.

    Opened with a run of N backslashes and a quote (JSON quoted inside a
    string: N = 1, quoted twice: N = 3, ...), it closes on a quote after a
    run of N + k * (2N + 2) backslashes, the run that decodes, level by level,
    to the same closing quote (a literal quote or backslash in the value has
    another length: 3 or 5 at N = 1); also on a bare quote (the enclosing
    string's end). Each run is read whole (it stops before a non-backslash),
    so its length is compared once. `run` names the group holding the
    opening run (one name per quote and key form: the rule holds four).

    Neither branch can fail once opened (a dangling backslash ends at the
    text's end too), so the rule never rescans and stays linear on the
    watchdog-bounded loop.
    """
    q = quote
    o = other
    stop = _NEXT_IN_EITHER if o else _NEXT_IN_QUOTES[q]
    closing = rf"(?:(?P={run})(?P={run})\\\\)*(?P={run}){q}"
    ends = rf"|\\*(?={o})" if o else ""
    return (
        rf"(?P<{run}>\\+){q}{opens}"
        rf"(?:(?!{stop})[^{q}{o}\\]|(?!{closing})\\+(?:{q}|(?![\\{o}])))*"
        rf"(?:{closing}|{q}|{stop}|\\*\Z{ends})"
        rf"|{q}{opens}"
        rf"(?:(?!{stop})[^{q}{o}\\]|\\+(?:(?!{stop})[^\\{o}]|{stop}|\Z))*"
        rf"(?:{q}|{stop}|\Z{ends})"
    )


# Best-effort secret/PII redaction. Order matters: structured secrets before the
# generic key=value rule. Documented as best-effort - it WILL miss novel formats.
_REDACTIONS = [
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"), "[REDACTED_PRIVATE_KEY]"),
    # Long opaque base64/hex run: PEM key bodies, API tokens, hashes, session
    # blobs. SECOND on purpose, before every other pattern: several later
    # rules backtrack quadratically on long unbroken alnum runs (measured:
    # seconds of CPU on a 100KB token), and redact() runs on the
    # watchdog-bounded collection loop -- collapsing every long run to a
    # marker first bounds them all to short tokens. Cosmetic cost: a >=38-char
    # JWT/AWS-key run reads [REDACTED_BLOB] instead of its specific marker;
    # it is redacted either way. 38 (not 40): a cephx secret is 38 base64
    # chars plus '==' padding and must not slip under the threshold.
    (re.compile(r"[A-Za-z0-9+/]{38,}={0,2}"), "[REDACTED_BLOB]"),
    (
        re.compile(r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+"),
        "[REDACTED_JWT]",
    ),
    (re.compile(r"AKIA[0-9A-Z]{16}"), "[REDACTED_AWS_KEY]"),
    (re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._\-]+"), "Bearer [REDACTED]"),
    # password inside a connection string user:pass@host. The \b anchor is
    # load-bearing: without it, `\w+://` re-tries the scheme match at every
    # offset of a long token (quadratic); with it, only at word starts.
    (re.compile(r"\b(\w+://[^:@\s/]+:)[^@\s/]+(@)"), r"\1[REDACTED]\2"),
    # generic secret assignment: key=value / key: value, as it always was, but
    # a value that opens with a quote (_OPENER), which the quoted rule below
    # reads whole, and a value stops before a key whose value it reads
    # (_NEXT_CREDENTIAL). Every other value is masked as before, and a value
    # left to the quoted rule is masked at least as far: this rule's value
    # stops at the first quote or blank after its opening quote.
    (
        re.compile(
            r"(?i)\b(password|passwd|pwd|secret|token|api[_-]?key|apikey|"
            r"access[_-]?key|authorization)\b\s*[=:]\s*(?!"
            + _OPENER
            + r")\"?'?(?:(?!"
            + _NEXT_CREDENTIAL
            + r")[^\s\"'])+"
        ),
        r"\1=[REDACTED]",
    ),
    # cephx keyring material (see the cephx rule below), read once before the
    # quoted rule so its value, whose opening quote could close a quoted
    # value before it (`token="cut [key="AQ..."]`), is masked first; its run
    # stops before a key the quoted rule reads, and it leaves the `key` of
    # `api-key`/`access-key` to the generic rules. The cephx rule below, as
    # it always was, reads what this one left.
    (
        re.compile(
            r"(?i)(?<!\bapi-)(?<!\baccess-)\bkey\s*[=:]\s*[\"']?(?:(?!"
            + _NEXT_CREDENTIAL
            + r")[A-Za-z0-9+/]){20,}={0,2}"
        ),
        "key=[REDACTED]",
    ),
    # quoted secret assignment: a quoted key (`"password": "..."`,
    # `'token': '...'`, `\"token\":` in JSON quoted inside a string; see
    # _QUOTED_KEY) with any value, also in a list (`"Authorization": ["..."]`),
    # and a bare key with a value that opens with a quote (_OPENER). The label
    # is group 1, captured by a lookahead. A quoted value goes WHOLE (see
    # _quoted_value) and stops before a key whose value could close it
    # (_NEXT_IN_QUOTES), after a bare key also at the other quote; a bare
    # value only when it is a JSON number (`{"token":null}` and
    # `Failed to parse "token": EIO` keep what follows), and not the start of
    # a word or an address (`"token": 7@host.example`, the email rule's).
    (
        re.compile(
            r"(?i)\b(?=("
            + _CREDENTIAL_LABELS
            + r")\b)(?:"
            + _QUOTED_KEY
            + _BLANKS
            + "[=:]"
            + _BLANKS
            + r"(?:\[\s*)?(?:"
            + _quoted_value('"', "dq")
            + "|"
            + _quoted_value("'", "sq")
            + r"|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?(?![\w.@%+-]))|"
            + _BARE_KEY
            + _BLANKS
            + "[=:]"
            + _BLANKS
            + r"(?:"
            + _quoted_value('"', "dq_bare", _OPENS, "'")
            + "|"
            + _quoted_value("'", "sq_bare", _OPENS, '"')
            + "))"
        ),
        r"\1=[REDACTED]",
    ),
    # cephx keyring material: `key = AQ...` / `key: AQ...`. A bare "key" label
    # is too common for the generic rule above, so this one additionally
    # requires a base64-looking value (>=20 chars) -- the shape ceph writes in
    # keyrings and quotes into its own parse errors. After the generic rules,
    # as before: its run may hold a label whose value they masked.
    (
        re.compile(r"(?i)\bkey\s*[=:]\s*[\"']?[A-Za-z0-9+/]{20,}={0,2}"),
        "key=[REDACTED]",
    ),
    (
        re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}"),
        "[REDACTED_EMAIL]",
    ),
    # The same key in quotes (`"key": "AQ..."`), last: a bare cephx key
    # inside its value, and an email (`{"key":"name@host"}`), are read first.
    (
        re.compile(
            r"(?i)(?<=[\"'])key\b\\*[\"']"
            + _BLANKS
            + "[=:]"
            + _BLANKS
            + r"\\*[\"']?[A-Za-z0-9+/]{20,}={0,2}"
        ),
        "key=[REDACTED]",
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
