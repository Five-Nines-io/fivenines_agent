import gzip
import http.client
import json
import math
import os
import re
import socket
import ssl
import sys
import threading
import time
from contextlib import ExitStack
from threading import Lock, Thread, current_thread
from typing import Callable, NamedTuple, Optional

import certifi

from fivenines_agent import payload_json
from fivenines_agent.agent_update import SEND_ANSWER, SEND_NETWORK, SEND_OK
from fivenines_agent.debug import debug, debug_enabled, lines_after, lines_later, log
from fivenines_agent.dns_resolver import DNSResolver, forget_after_connect_failure
from fivenines_agent.env import api_url, config_dir
from fivenines_agent.logs import (
    _CREDENTIAL_LABELS,
    _LABEL_PREFIX,
    _LABEL_START,
    ARROW,
    _hidden_spans,
    redact_tracked,
)
from fivenines_agent.scrub import ERROR_PRE_REDACT_MAX_LEN, log_safe
from fivenines_agent.server_address import (
    add_authorities,
    certificate_hint,
    custom_server,
    known_addresses,
    parse_address,
)
from fivenines_agent.signal_flag import SignalFlag
from fivenines_agent.state_file import replace_file

# gzip level for every POST body. The library default (9) is the slowest
# setting for a ~2-5% size win on JSON; level 6 is the standard speed/ratio
# trade and this code runs on every payload of every tick.
GZIP_LEVEL = 6

# Milliseconds from the start of a /collect payload's tick, before any
# collector ran, to this attempt to send it (#246): the collection, the
# synchronous /packages and /systemd_inventory POSTs after it, then the send
# queue (100 deep). Every age a payload carries (the Proxmox backups block's
# age_s, the PBS block's, handshake ages) was taken during the collection, and
# the server anchors an age as received_at - age; without this, a payload held
# through a /collect outage would be dated as late as it waited. The server
# adds it to an age (anchors received_at - age - wait). Every age was taken
# after the tick started, so the anchor errs older, never fresher, except by
# what the agent cannot measure: this request's own transit after the header
# is set (upload, proxies, the server's queueing before it stamps
# received_at), a host suspend (the monotonic clock stops), and the whole
# second an age_s truncates. A block's age counts from the END of its build,
# whose reads ran up to its budget earlier. The Proxmox and PBS contract
# fixtures tell the server to add it for their age_s, reading a missing
# header (an older agent) as 0, and to stamp received_at on arrival. The payload is gzipped before it is
# queued, so the wait travels as a header rather than a JSON field. Measured
# on time.monotonic(), never the wall clock, and taken again on every attempt,
# so a retry's backoff counts too.
QUEUED_MS_HEADER = "X-Fivenines-Queued-Ms"

# The request_options the agent starts with. A config the server pushes
# replaces them field by field, only with a usable value (#286): a config
# without request_options, or with a field missing, of another type, NaN,
# Infinity or outside its domain, used to make every later send raise (or
# never connect) until a restart, since only a successful send replaces the
# config.
REQUEST_OPTIONS_DEFAULTS = {"timeout": 5, "retry": 3, "retry_interval": 5}
# The largest value of each field the agent uses; a larger one is brought
# down to it, as the collection interval is capped at a day. Seconds for
# timeout and retry_interval, attempts for retry. The server sends 5, 3, 0.5.
REQUEST_OPTIONS_CAPS = {"timeout": 10, "retry": 5, "retry_interval": 10}
# The smallest timeout the agent uses, in seconds; a smaller positive one is
# brought up to it, like a larger one down to the cap (a founder decision):
# a timeout that short can fail every fresh connect and TLS handshake to a
# distant or loaded API, and a corrected config could then never arrive,
# since only a successful send replaces the config.
REQUEST_OPTIONS_FLOORS = {"timeout": 1}
# The longest one send's retry ladder may take, in seconds of wall clock: no
# attempt starts unless its timeout ends before it, and no backoff sleep
# outlasts it. The synchronous sends of the collection loop (the config
# fetch, /packages, /systemd_inventory) each fit under the systemd watchdog
# (WatchdogSec=90) with it, whatever request_options says. The defaults
# (5/3/5) and what the server sends today (5/3/0.5) fit it exactly as before:
# three attempts of up to 5s and their sleeps end by 45s. An attempt can still
# outlast its own timeout (an IPv4 then an IPv6 connect, the TLS handshake,
# the response: each a timeout of its own), which this does not cut.
SEND_LADDER_BUDGET = 45
# The answers to /collect by which the server refuses this agent, and how many
# sends in a row end on one before no update is asked for any more.
REFUSED_STATUSES = (401, 402)
REFUSALS_IN_A_ROW = 3
# Seconds between two looks at the agent's stop signal, for a thread that waits
# for what the stop makes useless.
STOP_LOOK = 0.25


def _request_option(name, value):
    """(value to use, problem): value None when the field keeps the current
    one, problem None when the server's value is used as sent."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None, "refused"
    if isinstance(value, float):
        if not math.isfinite(value):
            return None, "refused"
        if name == "retry":
            if not value.is_integer():
                return None, "refused"
            value = int(value)
    if name == "retry_interval":
        usable = value >= 0
    elif name == "retry":
        usable = value >= 1
    else:
        usable = value > 0
    if not usable:
        return None, "refused"
    cap = REQUEST_OPTIONS_CAPS[name]
    if value > cap:
        return cap, f"capped at {cap}"
    floor = REQUEST_OPTIONS_FLOORS.get(name)
    if floor is not None and value < floor:
        return floor, f"raised to {floor}"
    return value, None


# The request_options of a config that carries none (sanitize_request_options).
_ABSENT = object()

# The longest number _shown quotes; a longer one is shown by its length.
_SHOWN_NUMBER_CHARS = 32


def _shown(value):
    """How a refused or capped request_options value is logged: a number as
    it is, anything else by its type only, so a log line never copies a
    string or an object the server sent there (a credential pasted into the
    wrong field)."""
    if isinstance(value, (int, float)):
        text = repr(value)
        if len(text) <= _SHOWN_NUMBER_CHARS:
            return text
        return f"<{type(value).__name__} of {len(text)} digits>"
    return f"<{type(value).__name__}>"


def sanitize_request_options(received, current, problems=None):
    """The request_options to install from a config's *received* value
    (_ABSENT when the config has none): each field the server's value when
    usable (capped), else *current*'s. Each problem is appended to
    *problems* (a list) as (field, shown value, what was done), or (None,
    shown value, None) when *received* is not an object at all, its shown
    value None when it is _ABSENT."""
    if not isinstance(received, dict):
        if problems is not None:
            shown = None if received is _ABSENT else _shown(received)
            problems.append((None, shown, None))
        return {
            name: current.get(name, default)
            for name, default in REQUEST_OPTIONS_DEFAULTS.items()
        }
    options = {}
    for name, default in REQUEST_OPTIONS_DEFAULTS.items():
        if name in received:
            value, problem = _request_option(name, received[name])
            shown = _shown(received[name])
        else:
            value, problem, shown = None, "absent", None
        options[name] = current.get(name, default) if value is None else value
        if problem is not None and problems is not None:
            problems.append((name, shown, problem))
    return options


# Process-wide TLS context. Building one re-parses the whole CA bundle
# (~200KB of PEM), which is pure per-request waste before this was cached. The
# context is only ever used to wrap_socket, which is thread-safe.
_ssl_context = None
_ssl_context_lock = Lock()


def _get_ssl_context():
    global _ssl_context
    with _ssl_context_lock:
        if _ssl_context is None:
            # Use certifi if bundled, otherwise fallback to system CA certificates
            cert_path = certifi.where()
            if os.path.exists(cert_path):
                ctx = ssl.create_default_context(cafile=cert_path)
            else:
                ctx = ssl.create_default_context()
            # Python 3.10+ already defaults to TLS 1.2; pinned here so the floor
            # does not depend on the interpreter and OpenSSL a build bundles.
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            # The customer's own (API_URL, API_CA_FILE); nothing without them.
            add_authorities(ctx)
            _ssl_context = ctx
        return _ssl_context


def serialize_payload(data):
    """json+gzip a payload for enqueueing.

    The agent compresses metric payloads BEFORE they enter the buffering
    queue: a 100-deep queue of raw payload dicts is hundreds of MB of Python
    object graphs during an API outage (dict overhead is ~5-10x the JSON
    size), while the same backlog compressed is a few MB. _post sends bytes
    input as-is instead of re-serializing.

    payload_json.encode sends a non-finite float as null (#447): Infinity
    or NaN would make the server reject the whole tick.
    """
    return gzip.compress(
        payload_json.encode(data, "metrics payload"), compresslevel=GZIP_LEVEL
    )


# What a token the server hands out looks like: a host's per-host token is a
# UUID, an enrollment token 64 hex digits. The TOKEN file is read back by the
# Windows update bootstrap and passed to an elevated msiexec as a property,
# and msiexec has no escape for a quote, so a token that is not one word of
# this alphabet must never reach the file (the bootstraps refuse it too).
TOKEN_PATTERN = re.compile(r"[A-Za-z0-9._-]{1,256}")
# A host's own token, which the server gives in exchange for an enrollment token.
HOST_TOKEN_PATTERN = re.compile(r"[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}")


def valid_token(token):
    """True when `token` is a string of the token alphabet, 1-256 chars."""
    return isinstance(token, str) and TOKEN_PATTERN.fullmatch(token) is not None


def _failure_class(error):
    """SEND_ANSWER when the API answered something unusable (an HTTP error
    status, a body that is not UTF-8 JSON), SEND_NETWORK otherwise (DNS,
    connect, timeout, TLS, a connection dropped before an answer). The updater
    holds an answer against a new version and suspects the network for the
    rest."""
    if isinstance(error, (_HTTPStatusError, ValueError)):
        return SEND_ANSWER
    return SEND_NETWORK


class QueuedPayload(NamedTuple):
    """A serialize_payload blob and the time.monotonic() at which its tick
    started, from which QUEUED_MS_HEADER counts. `settled`, when set, is
    called once its send ended, with whether the server took it, or with None
    once the full queue dropped it unsent (uptime_checks.Link,
    prometheus_lookup)."""

    body: bytes
    waiting_since: float
    settled: Optional[Callable[[Optional[bool]], None]] = None


def _has_config(response):
    """Whether a /collect answer is the server's, not a proxy's page."""
    return isinstance(response, dict) and isinstance(response.get("config"), dict)


# How much of an error answer's body a log line quotes (#288): its first
# ERROR_BODY_EXCERPT characters once redacted, escaped and whitespace runs
# collapsed, taken from its first ERROR_BODY_SCAN bytes. Enough for a JSON
# error or an error page's title; the length says how much more there was.
ERROR_BODY_EXCERPT = 200
ERROR_BODY_SCAN = 4096
# At most this much of an error answer is read: a longer one leaves the
# connection undrained, so it is discarded instead of kept.
ERROR_BODY_READ_MAX = 65536


# A credential member with its WHOLE value: a key redact()'s rules name, also as
# the last component of a longer label (access_token, db_password), bare or
# quoted (single, double or escaped quotes: JSON inside a JSON string), then
# `:`, `=` or an ARROW, then a quoted string, escapes included and up to the
# text's end when the value was cut (a dangling backslash too), or a bare
# value (a number, a word). redact()'s generic rule stops a value at its first
# space or quote, and a quote between a JSON key and its colon hides the member
# from it. No nested quantifier; bounded: the text is at most 2,000 characters.
_SECRET_MEMBER = re.compile(
    r"(?i)(?:\\?[\"'])?("
    + _LABEL_START
    + _LABEL_PREFIX
    + "(?:"
    + _CREDENTIAL_LABELS
    + r")|\b(?:"
    + _CREDENTIAL_LABELS
    + r"))\b(?:\\?[\"'])?\s*"
    r"(?:(" + ARROW + r")|[:=])\s*"
    r"(?:\\?\"(?:[^\"\\]|\\.)*(?:\\?\"|\\?\Z)"
    r"|\\?'(?:[^'\\]|\\.)*(?:\\?'|\\?\Z)"
    r"|(?:(?:bearer|basic|digest|negotiate|token)\s+)?[^\s,;}\]\"'\\]+)"
)
# The keys whose marker counts in the length of an excerpt (_redacted), and what
# is counted after an arrow, from its second character.
_COUNTED_KEY = re.compile(
    r"(?i)password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|authorization"
)
_COUNTED_RUN = re.compile(r"[^\s,;}\]\"'\\]+")
# A copy of a text with its quotes and backslashes blanked character for
# character: what redact() finds in it is at the same positions in the text,
# and a quote between a JSON key and its colon (`"token":123`,
# `"key":"AQ..."`) no longer hides the member from redact().
_UNQUOTED = str.maketrans({'"': " ", "'": " ", "\\": " "})


def _redacted(text):
    """*text* with each run of what redact()'s rules and the members of a
    _COUNTED_KEY hide shown as one [REDACTED], and the spans there of the UNION
    of what every reading finds hidden, those runs included: what redact() drops
    from the text and from its _UNQUOTED copy (logs.redact_tracked), and every
    whole value _SECRET_MEMBER finds, overlapping matches included (an
    `Authorization: Token token="a b"` holds two). One reading can never
    undo what another hides, so a rule added to one never shows what
    another used to catch (each rewriting pass broke one the previous
    caught: an apostrophe user, a backslash in a value, a bare value).

    log_safe masks the spans once it cut the text, so that the end of an
    excerpt never depends on how long a hidden value is."""
    counted, hidden = bytearray(len(text)), bytearray(len(text))
    for reading in (text, text.translate(_UNQUOTED)):
        for position in redact_tracked(reading, [])[1]:
            counted[position] = 1
        for start, end in _hidden_spans(reading):
            hidden[start:end] = b"\1" * (end - start)
    match = _SECRET_MEMBER.search(text)
    while match:
        value, end = match.end(1), match.end()
        hidden[value:end] = b"\1" * (end - value)
        if _COUNTED_KEY.fullmatch(match[1]):
            if match[2]:
                end = _COUNTED_RUN.match(text, match.start(2) + 1).end()
            counted[value:end] = b"\1" * (end - value)
        match = _SECRET_MEMBER.search(text, match.start() + 1)
    shown, spans, length = [], [], 0
    for at, char in enumerate(text):
        if counted[at]:
            char = "" if at and counted[at - 1] else "[REDACTED]"
            hidden[at] = 1
        shown.append(char)
        if hidden[at]:
            if at and hidden[at - 1]:
                spans[-1][1] += len(char)
            else:
                spans.append([length, length + len(char)])
        length += len(char)
    return "".join(shown), [tuple(span) for span in spans]


def _cut(text, cut_inside):
    """*text* without its last run of non-blank characters when the cut
    that ended it fell inside that run (*cut_inside*): a credential cut
    there no longer has the shape redact() recognises (a cephx key under 20
    characters, a connection string before its `@`), so what is left of it
    must not be shown. Only a blank ends the run (a password may hold any
    other character). A loop, not a regex: a `\\S*\\Z` search is quadratic
    on a long run."""
    if not cut_inside:
        return text
    end = len(text)
    while end and not _ends_run(text[end - 1]):
        end -= 1
    return text[:end]


def _ends_run(char):
    """A blank, or a character no credential holds (non-ASCII: a credential
    is base64, hex, a connection string, a JWT), so a text in a script
    written without blanks is still shown."""
    return char.isspace() or char > "\x7f"


_MARKER = b"[REDACTED]"


def _without_secret(data, secret, limit):
    """data[:limit] with each occurrence of *secret* (bytes) that STARTS
    before *limit* replaced, the whole of it, even one that runs past
    *limit*: *data* holds limit + len(secret) bytes, so such an occurrence is
    whole in it, and nothing past *limit* is kept. Also says whether *limit*
    fell inside a replaced occurrence: nothing is left of it to cut."""
    parts, at = [], 0
    while True:
        found = data.find(secret, at)
        if found < 0 or found >= limit:
            parts.append(data[at:limit])
            return b"".join(parts), at > limit
        parts.append(data[at:found])
        parts.append(_MARKER)
        at = found + len(secret)


def _body_excerpt(body, complete=True, secret=None):
    """A short, single-line, redacted excerpt of an HTTP error body (bytes).

    A proxy or CDN error page is KBs of HTML, and the body may echo anything
    sent to it: logged whole on every attempt of every send, it filled the
    journal one physical line per line of HTML, unredacted (#288). *secret*
    (the token the request carried) is removed whatever labels it, whole even
    across the scan's end (_without_secret); a run a cut falls inside is
    dropped (_cut); whitespace runs are collapsed first, so an indented page
    still shows text; then the union of what every reading finds is hidden
    (_redacted) and log_safe runs; only then is it cut, so a credential
    across the cut is still caught. *complete* is False when only part of
    the body was read.
    """
    head, in_secret = body[:ERROR_BODY_SCAN], False
    if secret:
        secret = secret.encode("utf-8")
        head, in_secret = _without_secret(
            body[: ERROR_BODY_SCAN + len(secret)], secret, ERROR_BODY_SCAN
        )
    # Cut inside a run: the scan ended inside the request's token (gone,
    # but what precedes it in its run may be a credential's start), or before
    # an ASCII byte that does not end a run, or the read before the body's
    # end with nothing known of what follows. The token's marker is kept.
    marker = ""
    if in_secret:
        head, marker = head[: -len(_MARKER)], _MARKER.decode()
        cut_inside = True
    elif len(body) > ERROR_BODY_SCAN:
        cut_inside = not _ends_run(chr(body[ERROR_BODY_SCAN]))
    else:
        cut_inside = not complete
    text = _cut(head.decode("utf-8", errors="replace"), cut_inside) + marker
    text = " ".join(text.split())
    clipped = len(text) > ERROR_PRE_REDACT_MAX_LEN
    if clipped:
        cut_inside = not _ends_run(text[ERROR_PRE_REDACT_MAX_LEN])
        text = _cut(text[:ERROR_PRE_REDACT_MAX_LEN], cut_inside)
    text, spans = _redacted(text)
    excerpt = " ".join(log_safe(text, ERROR_BODY_EXCERPT, spans).split())
    # The same with nothing cut: a mark can be longer than what it hides.
    uncut = " ".join(log_safe(text, sys.maxsize, spans).split())
    size = f"{len(body)} bytes" if complete else f"over {len(body)} bytes"
    if not excerpt:
        if complete and len(body) <= ERROR_BODY_SCAN and not body.strip():
            return "(empty body)"
        return f"(nothing to show in its first {ERROR_BODY_SCAN} bytes, {size})"
    if (
        excerpt != uncut
        or len(text.encode("ascii", "backslashreplace")) > ERROR_BODY_EXCERPT
        or clipped
        or len(body) > ERROR_BODY_SCAN
        or not complete
    ):
        excerpt = f"{excerpt}... ({size})"
    return excerpt


class _HTTPStatusError(Exception):
    """Non-200 HTTP response. Distinct from transport errors so a reused
    connection's stale-socket rebuild (free, no retry consumed) never applies
    to a real server-side error -- that would double every request against an
    erroring API. Its message is the status and _body_excerpt of the body;
    *drained* says whether the whole body was read (the connection reusable)."""

    def __init__(self, message, drained=True):
        super().__init__(message)
        self.drained = drained


class Synchronizer(Thread):
    # Set in __init__; the class default keeps instances tests build without
    # it working.
    health = None
    # The request_options problems last logged (#286): logged once per change
    # of what the server sends, never once per config.
    _request_options_logged = ()
    # Called with each new config as it is installed, on the thread that read
    # it and under config_lock, so in the order of installation
    # (RemoteShell.configure, LogLines.configure). Set by Agent.__init__ before
    # the thread starts; each must return at once and log nothing: the error
    # line it wants logged, or None, is what it returns.
    on_config = ()

    # uptime_checks.Link: told whether each attempt to send to /collect got an
    # HTTP answer. None without one (tests, a partially-constructed instance).
    link = None

    # Sends to /collect refused since the last config, under config_lock.
    _refusals = 0

    # Whether the agent was asked to stop (its exit_event): the class default
    # keeps partially-constructed instances (tests) working.
    stopping = staticmethod(lambda: False)

    # Told of each config right before it is installed, under config_lock
    # (agent_update.UpdateRequest.withdraw).
    before_install = staticmethod(lambda config: None)

    # Whether what this thread sends now is a round's payload: not its start-up
    # config fetch, nor a config request the loop queued.
    _sending_a_round = False

    # Whether a new host's token is in memory and not yet on disk.
    _saving_first_token = False

    def __init__(
        self,
        token,
        queue,
        static_data=None,
        health=None,
        link=None,
        stopping=None,
        before_install=None,
    ):
        # A daemon (#284): a send stuck in a response that trickles in (the
        # socket timeout is per read) would otherwise hold the process at
        # exit, which joins every non-daemon thread without a timeout, and an
        # exception in Agent.__init__ after this thread started left a process
        # that never exited. Agent._cleanup waits for it under
        # shutdown.JOIN_TIMEOUT; a payload still in flight then is lost, like
        # the backlog _cleanup drops.
        Thread.__init__(self, name="synchronizer", daemon=True)
        # agent_update.HealthRecords: told how each METRICS payload fared
        # (the `acked` record the updater judges a new version by), or None.
        self.health = health
        self.link = link
        if stopping is not None:
            self.stopping = stopping
        if before_install is not None:
            self.before_install = before_install
        self._stop_event = SignalFlag()
        self.config_lock = Lock()
        # Single-flight guard: at most one get_config fetch in flight at a
        # time, across the startup fetch (run) and the main loop (get_config).
        self._config_fetch_lock = Lock()
        self.token = token
        self.config = {
            "enabled": None,
            "request_options": dict(REQUEST_OPTIONS_DEFAULTS),
        }
        self.queue = queue
        self.static_data = static_data or {}
        # Per-thread persistent connection. _post runs on the synchronizer
        # thread AND the uploader threads (send_logs / send_image_packages),
        # and http.client connections are not thread-safe, so each thread
        # keeps its own -- reused across requests to skip the per-POST DNS
        # query + TCP connect + TLS handshake this code used to pay.
        self._conn_local = threading.local()

    def run(self):
        # We fetch the config from the server before starting to collect metrics
        if not self.stopping():
            self._isolated(
                "startup config fetch failed (the collection loop fetches again)",
                self._fetch_config_once,
            )

        # Once stopped, what still waits is the last round's payload
        # (SynchronizationQueue.keep_newest): it is sent, in one attempt.
        while not (self._stop_event.is_set() and self.queue.empty()):
            data = self.queue.get()
            if data is not None:
                self._sending_a_round = isinstance(data, QueuedPayload)
                self._isolated("payload dropped", self.send_metrics, data)
                self.queue.task_done()

    def _isolated(self, outcome, fn, *args):
        """Run fn, logging what it raises instead of letting it end run().

        This thread is the agent's only sender. An exception escaping run()
        ended it while the process stayed up: the agent kept collecting into a
        queue nobody drained (dropping its oldest payloads), the host stopped
        reporting, and no supervisor restarts a process that is still running
        (#273). A payload whose send raised is dropped; a failed startup fetch
        is retried by the main loop's get_config().
        """
        try:
            fn(*args)
        except Exception as e:
            # *outcome* words it apart from _post's per-attempt line (#288).
            log(
                f"Synchronizer Error: {outcome}: {type(e).__name__}: {log_safe(e)}",
                "error",
            )

    def stop(self):
        self._stop_event.set()

    def _acquire_conn(self):
        """Cached connection for this thread, creating one when absent."""
        conn = getattr(self._conn_local, "conn", None)
        if conn is None:
            conn = self.get_conn()
            self._conn_local.conn = conn
        return conn

    def _has_cached_conn(self):
        return getattr(self._conn_local, "conn", None) is not None

    def _discard_conn(self):
        """Close and forget this thread's cached connection (if any)."""
        conn = getattr(self._conn_local, "conn", None)
        self._conn_local.conn = None
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass  # nosec B110  # best-effort close of a connection that is being dropped

    def _post(self, endpoint, data, waiting_since=None, held=None):
        """Generic POST with gzip, auth, and retries. Returns parsed JSON or None.

        *data* is either a dict (serialized + compressed here) or bytes already
        produced by serialize_payload (metric payloads are compressed at
        enqueue time so the buffering queue stays small). *waiting_since*,
        the time.monotonic() from which QUEUED_MS_HEADER counts, adds that
        header to each attempt. *held*, the caller's ExitStack: once an attempt
        is refused, the lines this send still logs are written when the caller
        leaves it.
        """
        if isinstance(data, (bytes, bytearray)):
            compressed_data = bytes(data)
            # Keep the in-flight request visible to a debugging operator even
            # on the pre-compressed path (the /collect common case).
            if debug_enabled():
                log(
                    f"Sending request to {endpoint}: "
                    f"<precompressed {len(compressed_data)} bytes>",
                    "debug",
                )
        else:
            # Gate on debug_enabled: log() checks the level only after the
            # argument is built, and str() of a full payload dict is real
            # per-request CPU at any log level without this guard.
            if debug_enabled():
                log(f"Sending request to {endpoint}: {data}", "debug")

            with debug("json_serialize") as d:
                json_data = payload_json.encode(data, f"{endpoint} payload")
                d.result = f"{len(json_data)} bytes"

            with debug("gzip_compress") as d:
                compressed_data = gzip.compress(json_data, compresslevel=GZIP_LEVEL)
                d.result = f"{len(json_data)} -> {len(compressed_data)} bytes ({100 - len(compressed_data) * 100 // len(json_data)}% reduction)"
        # The token this request carries, read once: another thread may swap
        # self.token meanwhile, and an error body echoing it must be scrubbed
        # of this one (#288).
        token = self.token
        headers = {
            "Content-Type": "application/json",
            "Content-Encoding": "gzip",
            "Content-Length": str(len(compressed_data)),
            "Authorization": f"Bearer {token}",
        }

        # The class of this request's last failure, read by send_metrics.
        self._conn_local.failure = SEND_NETWORK
        # The status its last attempt was answered, None for no answer.
        self._conn_local.status = None
        # Read once: the options installed (sanitize_request_options) when
        # this send started, for the whole ladder.
        options = self.config["request_options"]
        timeout = options["timeout"]
        deadline = time.monotonic() + SEND_LADDER_BUDGET
        try_count = 0
        while try_count < options["retry"]:
            if self._gives_up():
                break
            if time.monotonic() + timeout > deadline:
                log(
                    f"Synchronizer Error: giving up after {try_count} attempts: "
                    f"another would end past the {SEND_LADDER_BUDGET}s budget",
                    "error",
                )
                break
            reused = self._has_cached_conn()
            # The status of this attempt's answer, once one arrived.
            status = self._conn_local.status = None
            try:
                start_time = time.monotonic()
                conn = self._acquire_conn()
                if conn is None:
                    raise Exception(
                        "Failed to establish connection (DNS resolution or connection setup failed)"
                    )

                # This ladder's timeout, also on a connection made under
                # an earlier config: the budget check above counts on it.
                conn.timeout = timeout
                if getattr(conn, "sock", None) is not None:
                    conn.sock.settimeout(timeout)

                if waiting_since is not None:
                    # Taken after the connect, right before the request, so
                    # the connect and every earlier attempt count as waiting.
                    headers[QUEUED_MS_HEADER] = str(
                        max(0, int((time.monotonic() - waiting_since) * 1000))
                    )
                conn.request("POST", endpoint, compressed_data, headers)
                res = conn.getresponse()
                status = self._conn_local.status = res.status
                if self.link is not None and endpoint == "/collect":
                    self.link.answered()
                if res.status == 200:
                    body = res.read()
                else:
                    # Bounded (#288): only its first bytes are ever logged.
                    body = res.read(ERROR_BODY_READ_MAX + 1)

                if res.status == 200:
                    self._conn_local.took = (time.monotonic() - start_time) * 1000
                    if endpoint != "/collect":  # it may bring a token: said later
                        self._say_sync_time()
                    # The API answered: a body that decodes to null (None to
                    # send_metrics) is an unusable answer, not a network one.
                    self._conn_local.failure = SEND_ANSWER
                    return json.loads(body.decode("utf-8"))
                else:
                    drained = res.isclosed()
                    # A body that ends at the connection's close is not
                    # drained (isclosed() stays false) but was read whole
                    # when the read came back short.
                    complete = drained or (
                        res.length is None
                        and not res.chunked
                        and len(body) <= ERROR_BODY_READ_MAX
                    )
                    raise _HTTPStatusError(
                        f"HTTP {res.status}: {_body_excerpt(body, complete, token)}",
                        drained,
                    )
            except Exception as e:
                if status is not None and status != 200:
                    # The API answered an error status, whatever then broke
                    # while its body was read (a truncated error page).
                    self._conn_local.failure = SEND_ANSWER
                else:
                    self._conn_local.failure = _failure_class(e)
                if isinstance(e, _HTTPStatusError) and e.drained:
                    # The error body was fully drained (res.read() above), so
                    # the connection itself is healthy and reusable. Closing
                    # it here would make every retry against an ERRORING API
                    # (a 429/500 burst) pay a fresh DNS + TCP + TLS handshake
                    # -- a fleet-wide reconnect storm against a server that is
                    # already struggling. If the server also sent
                    # "Connection: close", auto_open=0 surfaces that as a
                    # transport error on the next attempt, which rebuilds.
                    pass
                else:
                    self._discard_conn()
                if (
                    self.link is not None
                    and endpoint == "/collect"
                    and status is None
                    # A kept-alive connection the server had closed fails at
                    # once and is rebuilt just below: no cut. One that timed
                    # out is.
                    and (not reused or isinstance(e, TimeoutError))
                ):
                    self.link.unanswered()
                if reused and status is None:
                    # A kept-alive socket the server closed between requests
                    # fails on first reuse, before any status arrives (once
                    # one did, the server answered: a real attempt). Rebuild once without consuming a
                    # retry or logging an error -- this is the expected cost
                    # of connection reuse, not a real failure. The rebuilt
                    # attempt starts with no cached conn, so a second failure
                    # in a row is counted normally.
                    log(f"Reconnecting after stale connection: {e}", "debug")
                    continue
                try_count += 1
                if held is not None and status in REFUSED_STATUSES:
                    held.enter_context(lines_later())
                self._say_sync_time()  # of a 200 that brings nothing to save
                # log_safe: a transport error can quote what the network
                # sent too. Worded apart from _isolated's dropped-payload line.
                log(
                    f"Synchronizer Error: attempt {try_count} of "
                    f"{options['retry']} on {endpoint} failed: {log_safe(e)}",
                    "error",
                )
                # Cut to what is left of the ladder's budget, read again
                # after the log line (a blocked stdout must not stretch the
                # ladder: the budget wins over the nominal backoff).
                sleep_time = min(
                    options["retry_interval"] * try_count,
                    max(deadline - time.monotonic(), 0),
                )
                log(f"Retrying in {sleep_time} seconds", "error")
                sleep_time = min(sleep_time, max(deadline - time.monotonic(), 0))
                if self._rest(sleep_time):
                    break

        return None

    def _say_sync_time(self):
        took = vars(self._conn_local).pop("took", None)
        if took is not None:
            log(f"Sync time: {took} ms", "debug")

    def _gives_up(self):
        """Whether a send of the current thread must start no attempt, its first
        included: the send then fails, and nothing takes it for done.

        A round's payload is still sent after a stop signal: the loop finishes
        its round. Any other send ends there (#443), or at stop() when an error
        ended the loop: a config request, which would take the last round's
        time, an inventory or a log bundle, which the next agent does again."""
        return not self._sends_rounds() and (
            self.stopping() or self._stop_event.is_set()
        )

    def _sends_rounds(self):
        """Whether the current thread is the sender, at a round's payload."""
        return current_thread() is self and self._sending_a_round

    def _rest(self, seconds):
        """Wait before the next attempt; True when there must be none: at stop()
        for a round's payload, as _gives_up says for the rest."""
        if self._sends_rounds():
            return self._stop_event.wait(timeout=seconds)
        end = time.monotonic() + seconds
        while not self._gives_up():
            left = end - time.monotonic()
            if left <= 0:
                return False
            self._stop_event.wait(timeout=min(left, STOP_LOOK))
        return True

    def send_metrics(self, data):
        """Send metrics to /collect and update config from response.

        *data* is a dict (a config fetch), serialize_payload bytes, or a
        QueuedPayload: a tick the agent loop queued, sent with the time
        since that tick started (QUEUED_MS_HEADER).
        """
        waiting_since = settled = None
        if isinstance(data, QueuedPayload):
            data, waiting_since, settled = data
        # What the answer brings is done, and a refusal counted (_take_in; _post
        # holds its lines), before any line about it: a stdout nobody reads would
        # hold this thread at the line until a stop's limit ends the agent.
        with ExitStack() as held:
            response = None
            try:
                response = self._post(
                    "/collect", data, waiting_since=waiting_since, held=held
                )
            finally:
                if settled is not None:
                    settled(_has_config(response))
            held.enter_context(lines_later())
            self._take_in(response, waiting_since)
            self._say_sync_time()

    def _take_in(self, response, waiting_since):
        """What an answer of /collect brings: a host's own token, on disk first,
        then the config. In lines_later(), so config_lock is never held at a
        line."""
        if response is None:
            if getattr(self._conn_local, "status", None) in REFUSED_STATUSES:
                self._count_refusal()
            if waiting_since is not None:
                self._record_send(getattr(self._conn_local, "failure", SEND_NETWORK))
            return
        if not _has_config(response):
            if waiting_since is not None:
                self._record_send(SEND_ANSWER)
            # A 200 whose body is not a config (a proxy or maintenance page
            # answering {"status": "ok"}, a JSON list): keep the current
            # config, and its token, rather than raise (#247). The startup
            # fetch also runs on the collection loop (get_config), where no
            # _isolated catches it.
            log(
                "Synchronizer Error: /collect answered 200 without a config; "
                "keeping the current one",
                "error",
            )
            return
        if "token" in response:
            self._swap_token(response["token"])
        config = dict(response["config"])
        if config.get("enabled") is None:
            # Asks for nothing. The key tells it from the agent's defaults,
            # which have none (UpdateRequest.apply).
            config["agent_update"] = None
        problems = []
        told = []
        # Merged and installed under one lock: the collection loop's own
        # fetch (get_config) can install a config while a queued tick's
        # answer is merged, and a field kept from a stale current value
        # would undo the other's.
        with self.config_lock:
            config["request_options"] = sanitize_request_options(
                config.get("request_options", _ABSENT),
                self.config["request_options"],
                problems,
            )
            self._install(config)
            self._refusals = 0
            log_now = self._request_options_changed(problems)
            for listener in self.on_config:
                try:
                    told.append(listener(config))
                except Exception as e:
                    # Never this thread's, the agent's only sender, nor the
                    # collection loop's, which also fetches a config here.
                    told.append(
                        f"Synchronizer Error: config listener failed: {log_safe(e)}"
                    )
        if log_now:
            self._log_request_options(problems)
        for line in filter(None, told):
            log(line, "error")
        # Only a queued tick (a QueuedPayload) is a METRICS payload: the
        # start-up get_config also comes through here, and the server answers
        # it before ingesting anything, so it proves nothing about a version.
        if waiting_since is not None:
            self._record_send(SEND_OK)

    def _install(self, config):
        """Under config_lock."""
        try:
            # In this order: what it does is for the config that comes.
            self.before_install(config)
        except Exception as e:  # the config counts, whatever that met
            log(f"Synchronizer Error: before_install: {type(e).__name__}", "error")
        self.config = config

    def _count_refusal(self):
        """One send to /collect, whatever its attempts, that the server refused.
        After REFUSALS_IN_A_ROW the installed config asks for no update until
        the next one comes. The request follows the installed config
        (UpdateRequest), so it is changed there, and nothing else of the config
        is."""
        with self.config_lock:
            self._refusals += 1
            if self._refusals != REFUSALS_IN_A_ROW:
                return
            self._install({**self.config, "agent_update": None})
        log(
            f"agent_update: refused by the server {REFUSALS_IN_A_ROW} times in a "
            "row, no update is asked for until it sends a config",
            "info",
        )

    def _request_options_changed(self, problems):
        """Whether what was refused or capped of the server's request_options
        changed since the last config (#286): the config comes back on every
        send, and it is said once per change. Called under config_lock."""
        key = tuple(problems)
        if key == self._request_options_logged:
            return False
        self._request_options_logged = key
        return bool(problems)

    def _log_request_options(self, problems):
        """Say what was refused or capped of the server's request_options."""
        if problems[0][0] is None:
            what = (
                "has no request_options"
                if problems[0][1] is None
                else "request_options is not an object"
            )
            log(
                f"Synchronizer Error: the server's config {what}; keeping the "
                "current timeout, retry and retry_interval",
                "error",
            )
            return
        parts = [
            f"{name} absent" if shown is None else f"{name}={shown} {problem}"
            for name, shown, problem in problems
        ]
        log(
            "Synchronizer Error: the server's request_options has "
            f"{', '.join(parts)}; a refused or absent field keeps its current "
            "value",
            "error",
        )

    def _record_send(self, outcome):
        if self.health is not None:
            self.health.metrics_sent(outcome)

    def _swap_token(self, new_token):
        """Persist the per-host token received after enrollment."""
        if not valid_token(new_token):
            # Kept out of the log: the value may be a real token with one
            # stray character, and log lines reach the journal.
            log(
                "Synchronizer Error: the server sent a token outside the "
                "token alphabet; keeping the current one",
                "error",
            )
            return
        # Before the token, which finish_enrollment reads first.
        self._saving_first_token = HOST_TOKEN_PATTERN.fullmatch(self.token) is None
        self.token = new_token
        token_path = os.path.join(config_dir(), "TOKEN")
        try:
            # Through a temp file, fsynced, then os.replace (#394): written in
            # place, a crash or a full disk between the truncate and the write
            # left TOKEN empty or cut short, and the restarted agent could no
            # longer authenticate. Owner-only (0600 from creation, whatever
            # the umask): a reader with the token can POST get_config and
            # receive every service credential the config carries. On Windows
            # the new file takes the protected ACL the MSI gave TOKEN.
            replace_file(
                token_path,
                new_token.encode("ascii"),
                durable=True,
                keep_windows_acl=True,
            )
            log("Token swapped successfully", "info")
        except PermissionError:
            log(
                f"Permission denied writing to {token_path}. Proceeding with in-memory token.",
                "warn",
            )
        except Exception as e:
            log(f"Error saving token: {e}", "error")
        finally:
            self._saving_first_token = False

    def send_packages(self, packages_data):
        """Send packages data to /packages. Returns response or None."""
        return self._post("/packages", packages_data)

    def send_logs(self, bundle):
        """Send a log-capture bundle to /logs. Returns response or None.

        Mirrors send_packages: gzip + auth + bounded retries via _post. Called
        from the dedicated LogUploader thread (not the collection loop or the
        /collect synchronizer drain), so a slow/large upload never blocks metric
        collection or config sync.
        """
        return self._post("/logs", bundle)

    def send_systemd_inventory(self, inventory_data):
        """Send systemd inventory snapshot to /systemd_inventory. Returns response or None."""
        return self._post("/systemd_inventory", inventory_data)

    def send_image_packages(self, image_packages_data):
        """Send one Docker image's OS package inventory to /image_packages.
        Returns the parsed response (truthy) on a 200, None otherwise.

        Mirrors send_packages / send_logs: gzip + auth + bounded retries via
        _post. Called from the dedicated ImageInventoryUploader thread (never the
        collection loop or the /collect drain), so a slow upload cannot block
        metric collection or config sync. The server answers 200 for every
        definitive outcome including refusals (so the digest is marked done and
        not retried); non-200 is transient only."""
        return self._post("/image_packages", image_packages_data)

    def send_apt_state(self, apt_state):
        """Send the apt state (agent #347) to /apt_state: the full payload,
        {hash, unchanged: true}, {status: error, reason} or {status:
        unavailable}. Returns the parsed response (truthy) on a 200, None
        otherwise. Called from the AptStateWorker thread only."""
        return self._post("/apt_state", apt_state)

    def lines_conn(self, address):
        """A connection to the address of the journal's lines, a ServerAddress.
        It can have API_URL's very name: the log says which one it is about.
        That it does not answer is log_lines.py's to say."""
        return self.get_conn(address, "the address of the log lines")

    def get_conn(self, server=None, what=None):
        """A connection to *server*, a ServerAddress, API_URL's when it is not
        given; None when there is none. *what* it is, for the log, is said when
        it is not API_URL's."""
        to = f" to {what}" if what else ""
        server = server or parse_address(api_url())
        if server.tls:
            hostname, port = server.host, server.port
            # Without API_URL (None) every address comes from DNS.
            known, dns_timeout = known_addresses(server)
            dns_options = {} if dns_timeout is None else {"timeout": dns_timeout}
            # Why a connection failed is said for a customer's own server:
            # its certificate or its firewall is theirs to put right.
            failure_level = "error" if custom_server() else "debug"

            resolver = DNSResolver(hostname)
            ssl_context = _get_ssl_context()

            # The resolvers whose address failed to connect or complete TLS:
            # their answers are then forgotten (#283). Each is the one that
            # gave that family's answer: another thread may replace the
            # module resolver between the two families.
            failed_resolvers = []
            # Try IPv4 first, then fallback to IPv6
            for record_type, af in [("A", socket.AF_INET), ("AAAA", socket.AF_INET6)]:
                sock = None
                api_ip = None
                try:
                    if known is not None:
                        api_ip = known.get(af)
                        if api_ip is None:
                            continue
                    else:
                        answers = resolver.resolve(record_type, **dns_options)
                        if not answers:
                            continue
                        api_ip = answers[0].address
                    log(f"Trying {record_type} ({api_ip}) for {hostname}", "debug")

                    sock = socket.socket(af, socket.SOCK_STREAM)
                    sock.settimeout(self.config["request_options"]["timeout"])
                    sock.connect((api_ip, port))
                    sock = ssl_context.wrap_socket(sock, server_hostname=hostname)

                    conn = http.client.HTTPSConnection(
                        hostname,
                        port,
                        timeout=self.config["request_options"]["timeout"],
                        # Not used (the socket is connected). Without it
                        # http.client builds a default context, which on
                        # Windows loads every store whole: one bad entry there
                        # would fail this connection, already checked.
                        context=ssl_context,
                    )
                    conn.sock = sock
                    # The connection is cached and reused across requests now.
                    # Without this, a server-side "Connection: close" leaves
                    # sock=None on the cached conn and http.client's auto_open
                    # silently RECONNECTS through its own connect(): system
                    # getaddrinfo (bypassing our resolver + IPv4/IPv6
                    # fallback), a default system-CA context (bypassing the
                    # bundled certifi trust root the PyInstaller build relies
                    # on) and default port 443 (ignoring a custom api_url
                    # port). auto_open=0 makes that state raise NotConnected
                    # instead, which flows into _post's free stale-connection
                    # rebuild through this function's intended path.
                    conn.auto_open = 0
                    log(f"Connected via {record_type} ({api_ip})", "debug")
                    for failed in failed_resolvers:
                        forget_after_connect_failure(hostname, failed)
                    return conn
                except Exception as e:
                    if api_ip is not None and known is None:
                        failed_resolvers.append(resolver.used)
                    # Close the half-open socket rather than leaving the fd to
                    # the GC: a failed connect/wrap per attempt per retry adds
                    # up during a long API outage.
                    if sock is not None:
                        try:
                            sock.close()
                        except Exception:
                            pass  # nosec B110  # best-effort close; the connect failure is logged just below
                    log(
                        f"Failed to connect{to} via {record_type}: {e}"
                        f"{certificate_hint(e)}",
                        failure_level,
                    )
                    continue

            for failed in failed_resolvers:
                forget_after_connect_failure(hostname, failed)
            log(
                f"Could not connect to {what or 'API host'}: {hostname} "
                "(tried IPv4 and IPv6)",
                "debug" if what else "error",
            )
            return None
        else:
            conn = http.client.HTTPConnection(
                server.host,
                server.port,
                timeout=self.config["request_options"]["timeout"],
            )
            return conn

    def _fetch_config_once(self, wait_timeout=0):
        """Fire one get_config fetch unless another is already in flight.

        Both the startup fetch (run) and the main loop (get_config) land here
        while self.token can still be an ENROLLMENT token; two concurrent
        fetches enroll the same machine twice and mint a duplicate host (the
        server dedup key is machine_id, which not every install can persist).
        A failed fetch releases the guard so a later call retries: one in
        flight, not one ever. The recheck under config_lock closes the window
        where the winning fetch already populated the config before we got
        the guard.

        On contention the loser never fetches. With wait_timeout it may wait
        (bounded) for the in-flight fetch to finish -- so a healthy startup
        ticks as soon as the config lands instead of a poll interval later --
        but it returns without fetching even if that fetch failed: stacking a
        wait plus a fresh retry ladder (SEND_LADDER_BUDGET each) in one loop iteration
        could outlast the systemd watchdog (90s). The next loop pass finds
        the guard free and retries as the fetcher.
        """
        if not self._config_fetch_lock.acquire(blocking=False):
            self._wait_for_fetch(wait_timeout)
            return
        try:
            with self.config_lock:
                # .get: a config the server sent without "enabled" reads as
                # not fetched yet, never as a KeyError out of the loop.
                if self.config.get("enabled") is not None:
                    return
            self.send_metrics({"get_config": True, **self.static_data})
        finally:
            self._config_fetch_lock.release()

    def _wait_for_fetch(self, timeout):
        """Wait for the fetch in flight to end, or for a stop signal: no round
        would use the config it brings (#443). What an agent that stops still
        needs of that answer, finish_enrollment waits for."""
        end = time.monotonic() + timeout
        while not self.stopping():
            left = end - time.monotonic()
            if left <= 0:
                return
            if self._config_fetch_lock.acquire(timeout=min(left, STOP_LOOK)):
                self._config_fetch_lock.release()
                return

    def finish_enrollment(self, for_config=False):
        """For an agent that stops while it still holds an enrollment token: wait
        until the fetch in flight has ended and its answer's token is saved. The
        server creates the host before it answers, and gives that token to no
        later request but one with the same machine_id, which not every install
        can keep: another would create the host a second time. No other attempt
        begins (_gives_up), and the stop's own limit holds over this wait: it is
        bounded here for an agent without the thread that counts it. With
        `for_config`, also while no config has come yet."""
        with self.config_lock:
            missing = for_config and self.config.get("enabled") is None
        if (
            missing
            or HOST_TOKEN_PATTERN.fullmatch(self.token) is None
            or self._saving_first_token
        ):
            if self._config_fetch_lock.acquire(timeout=SEND_LADDER_BUDGET):
                self._config_fetch_lock.release()

    def with_config(self, look):
        """look(the config installed), none other installed until it returns; it
        fetches nothing."""
        with lines_after(self.config_lock):
            return look(self.config)

    def get_config(self):
        with self.config_lock:
            config = self.config
        if config.get("enabled") is None:
            # One ladder: enough to sit out the startup fetch's full retry
            # ladder, while keeping this call (plus the caller's 25s
            # disabled-branch wait) under the 90s systemd watchdog.
            self._fetch_config_once(wait_timeout=SEND_LADDER_BUDGET)
            with self.config_lock:
                return self.config
        return config
