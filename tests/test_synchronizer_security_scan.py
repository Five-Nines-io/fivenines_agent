"""Tests for the Synchronizer: _post, the /collect token swap, send_metrics,
the run() queue drain, the send_* endpoints, get_config and get_conn."""

import gzip
import http.client
import io
import json
import os
import random
import re
import socket
import ssl
import sys
from threading import Event
from unittest.mock import ANY, MagicMock, call, patch

import pytest

import fivenines_agent.dns_resolver as dns_resolver_module
import fivenines_agent.synchronizer as synchronizer_module
from fivenines_agent import state_file
from fivenines_agent.logs import redact, redact_tracked
from fivenines_agent.scrub import ERROR_PRE_REDACT_MAX_LEN
from fivenines_agent.synchronizer import (
    ERROR_BODY_SCAN,
    Synchronizer,
    serialize_payload,
    valid_token,
)


def make_synchronizer():
    """Create a Synchronizer with a mock queue, without starting the thread."""
    queue = MagicMock()
    sync = Synchronizer.__new__(Synchronizer)
    sync._stop_event = Event()
    sync.config_lock = __import__("threading").Lock()
    sync._config_fetch_lock = __import__("threading").Lock()
    sync.token = "test-token"
    sync.config = {
        "enabled": True,
        "request_options": {"timeout": 5, "retry": 3, "retry_interval": 0},
    }
    sync.queue = queue
    sync.static_data = {}
    sync._conn_local = __import__("threading").local()
    return sync


def _ok_conn(*bodies):
    """A connection answering 200 with JSON: {"ok": True} by default, the one
    body given to every request, or several bodies one per request, in order."""
    conn = MagicMock()
    responses = []
    for body in bodies or ({"ok": True},):
        response = MagicMock()
        response.status = 200
        response.read.return_value = json.dumps(body).encode("utf-8")
        responses.append(response)
    if len(responses) == 1:
        conn.getresponse.return_value = responses[0]
    else:
        conn.getresponse.side_effect = responses
    return conn


# --- _post ---


@patch.object(Synchronizer, "get_conn")
def test_post_success(mock_get_conn):
    sync = make_synchronizer()
    mock_conn = MagicMock()
    mock_response = MagicMock()
    mock_response.status = 200
    mock_response.read.return_value = json.dumps({"ok": True}).encode("utf-8")
    mock_conn.getresponse.return_value = mock_response
    mock_get_conn.return_value = mock_conn

    result = sync._post("/test", {"data": 1})
    assert result == {"ok": True}
    mock_conn.request.assert_called_once()
    args = mock_conn.request.call_args[0]
    assert args[0] == "POST"
    assert args[1] == "/test"


@patch.object(Synchronizer, "get_conn")
def test_post_http_error_retries(mock_get_conn):
    sync = make_synchronizer()
    mock_conn = MagicMock()
    mock_response = MagicMock()
    mock_response.status = 500
    mock_response.read.return_value = b"Internal Server Error"
    mock_conn.getresponse.return_value = mock_response
    mock_get_conn.return_value = mock_conn

    result = sync._post("/test", {"data": 1})
    assert result is None
    # 3 attempts over ONE dialed connection: an HTTP error leaves the drained,
    # healthy connection cached instead of paying a reconnect per retry.
    assert mock_conn.request.call_count == 3
    assert mock_get_conn.call_count == 1


def _error_conn(status, body):
    conn = MagicMock()
    response = MagicMock()
    response.status = status
    response.read.return_value = body
    conn.getresponse.return_value = response
    return conn


def _attempt_lines(mock_log):
    return [
        c.args[0]
        for c in mock_log.call_args_list
        if c.args[0].startswith("Synchronizer Error: attempt")
    ]


# Value: protects=an error answer's body is logged as one short redacted line
# per attempt, with its status, the endpoint and the attempt count (#288);
# fails_when=the line quotes the whole body (KBs of a proxy's HTML page on
# every retry of every tick), keeps its newlines (one journal line per HTML
# line, or a forged one), echoes a credential, or reads like _isolated's
# dropped-payload line; why_new=no test looked at the attempt line;
# seam=the connection answers a 502 page; no_claim=what real proxies send.
@patch.object(Synchronizer, "get_conn")
def test_post_logs_a_short_redacted_excerpt_of_an_error_page(mock_get_conn):
    page = (
        "<html>\n  <head><title>502 Bad Gateway</title></head>\n"
        "  <body>\n    password=hunter2secret\n"
        + "    <p>filler</p>\n" * 400
        + "  </body>\n</html>\n"
    ).encode("utf-8")
    mock_get_conn.return_value = _error_conn(502, page)
    sync = make_synchronizer()
    sync.config["request_options"]["retry"] = 2

    with patch.object(synchronizer_module, "log") as mock_log:
        assert sync._post("/collect", {"data": 1}) is None

    lines = _attempt_lines(mock_log)
    prefix = "Synchronizer Error: attempt {} of 2 on /collect failed: HTTP 502: "
    assert len(lines) == 2
    assert lines[0].startswith(prefix.format(1))
    assert lines[1].startswith(prefix.format(2))
    line = lines[0]
    assert "<title>502 Bad Gateway</title>" in line
    assert "hunter2secret" not in line and "[REDACTED]" in line
    assert "\n" not in line and "  " not in line
    assert line.endswith(f"... ({len(page)} bytes)")
    assert len(line) < len(prefix) + synchronizer_module.ERROR_BODY_EXCERPT + 40


TOKEN = "12345678-1234-1234-1234-123456789abc"


@pytest.mark.parametrize(
    "body, complete, shown",
    [
        (b"", True, "(empty body)"),
        (b'  {"error":\n "rate limited"}\r\n', True, '{"error": "rate limited"}'),
        # Not UTF-8: still the status, never a UnicodeDecodeError in its place.
        (b"\xff\xfeoops", True, "\\ufffd\\ufffdoops"),
        # Only the scan's first bytes are read; past them the length says so.
        (b"ab " * 2000, True, f"{'ab ' * 66}ab... (6000 bytes)"),
        # Short once collapsed, but cut by the scan: the length still says so.
        (b"ok" + b" " * 5000, True, "ok... (5002 bytes)"),
        # No text where it was scanned is not an empty body.
        (
            b" " * 5000 + b"Backend Unavailable",
            True,
            "(nothing to show in its first 4096 bytes, 5019 bytes)",
        ),
        (b"\n", False, "(nothing to show in its first 4096 bytes, over 1 bytes)"),
        # Only part of the body was read: never presented as whole, and what
        # it ends with may be a cut credential, so it is not shown.
        (b"short", False, "(nothing to show in its first 4096 bytes, over 5 bytes)"),
        # Escaped BEFORE the cut: a long non-ASCII body keeps its suffix.
        ("\u63a5".encode() * 3000, True, "\\u63a5" * 33 + "\\u... (9000 bytes)"),
        # A JSON-quoted credential and the agent's own token, labelled or not.
        (b'{"token":"s3cr3t-v4lue"}', True, '{"token[REDACTED]}'),
        # A value with a backslash, a space, or cut before its closing quote
        # loses all of it.
        (b'{"password":"ab\\cd ef"}', True, '{"password[REDACTED]}'),
        (b'{"Api_Key" : "a b c", "n": 1}', True, '{"Api_Key[REDACTED], "n": 1}'),
        (b'{"secret":"abc def', True, '{"secret[REDACTED]'),
        (b"password='a b c' rest", True, "password[REDACTED] rest"),
        # A key and its value joined by an arrow.
        (b'{:password=>"a, b=c d"} x', True, "{:password[REDACTED]} x"),
        (b"['token' => 'a, b=c d'] x", True, "['token[REDACTED]] x"),
        # The labels redact() reads beside its rules' ones.
        (b'{"DB_PASS": "a b"}', True, '{"DB_PASS":[REDACTED]}'),
        (b"PGPASSWORD='a b' psql", True, "PGPASSWORD=[REDACTED]' psql"),
        # The last component of a longer label.
        (b'{"db_password":"one two=a"}', True, '{"db_password[REDACTED]}'),
        (b'{"private_key":"one two=a"}', True, '{"private_key[REDACTED]}'),
        (b'{"proxy_pass": "http://a"}', True, '{"proxy_pass": "http://a"}'),
        (b"pass: 12 fail: 3 a => b", True, "pass: 12 fail: 3 a => b"),
        (b'{"tests_pass": 42, "n": 1}', True, '{"tests_pass": 42, "n": 1}'),
        # A bare value, single quotes, and a quoted key redact() knows only
        # unquoted (cephx).
        (b'{"token":123456, "n": 1}', True, '{"token[REDACTED] "n": 1}'),
        (b"{'password': 'example'}", True, "{'password[REDACTED]}"),
        (b'{"key":"ABCDEFGHIJKLMNOPQRSTUVWX"}', True, '{"[REDACTED]"}'),
        # A key that only starts like one is not a credential.
        (b'{"secret_name":"visible"}', True, '{"secret_name":"visible"}'),
        # An unquoted authorization header loses its scheme and credential.
        (
            b"Authorization: Bearer abcDEF123.ghi tail",
            True,
            "Authorization[REDACTED] tail",
        ),
        # The token the request carried, across the scan's end: whole, and
        # nothing of it once it starts past the scan.
        (b" " * 4080 + TOKEN.encode(), True, "[REDACTED]... (4116 bytes)"),
        (
            b" " * 4096 + TOKEN.encode(),
            True,
            "(nothing to show in its first 4096 bytes, 4132 bytes)",
        ),
        (f"echo {TOKEN} back".encode(), True, "echo [REDACTED] back"),
        # Redacted BEFORE the cut: a credential across it is still caught.
        # (Cut first, it read postgres://user:hunt.)
        (
            b"x " * 90 + b"postgres://user:hunter2@db/x",
            True,
            "x " * 90 + "postgres://user:[RED... (208 bytes)",
        ),
        # A connection string whose user holds an apostrophe still loses its
        # password.
        (b"postgres://o'neil:hunter2@db/x", True, "postgres://o'neil:[REDACTED]@db/x"),
        # Escaped JSON inside JSON: the escaped quotes are matched too (the
        # value's end reads as an escape, so the match runs to the outer
        # quote: more is redacted, never less).
        (
            b'{"msg":"{\\"password\\":\\"hun\\\\ter2\\"}"}',
            True,
            '{"msg":"{\\"password[REDACTED]}',
        ),
        # Whitespace is collapsed before log_safe's caps: an indented page
        # still shows its text (whole here: nothing was cut).
        (b" " * 3000 + b"Backend down", True, "Backend down"),
        (
            b"ok" + b" " * 2998 + b"Backend down",
            True,
            "ok Backend down",
        ),
        # A value masked whole takes its own place in the excerpt.
        (
            b'DB_PASS="' + b"ab cd " * 40 + b'" the rest',
            True,
            "DB_PASS=[REDACTED]... (259 bytes)",
        ),
        (
            b'{"private_key":"ab cd ef","error":"refused"}',
            True,
            '{"private_key[REDACTED],"error":"refused"}',
        ),
        # One run cut by redact()'s bound: not shown, still marked cut.
        (b"A" * 2500, True, "(nothing to show in its first 4096 bytes, 2500 bytes)"),
    ],
    ids=[
        "empty",
        "json",
        "not-utf8",
        "long",
        "cut-by-scan",
        "blank-scan",
        "blank-partial",
        "partial",
        "non-ascii",
        "json-key",
        "backslash-value",
        "spaced-value",
        "cut-value",
        "single-quoted-value",
        "ruby-arrow",
        "php-arrow",
        "prefixed-pass",
        "pgpassword",
        "prefixed-password",
        "private-key",
        "nginx-directive",
        "no-assignment",
        "counter",
        "bare-value",
        "single-quoted-key",
        "quoted-cephx-key",
        "key-prefix",
        "bare-bearer",
        "token-across-scan-end",
        "token-past-scan-end",
        "own-token",
        "across-the-cut",
        "apostrophe-user",
        "escaped-json",
        "leading-blanks",
        "inner-blanks",
        "value-in-its-place",
        "longer-label",
        "clipped-before-redact",
    ],
)
def test_error_body_excerpt_shapes(body, complete, shown):
    assert synchronizer_module._body_excerpt(body, complete, TOKEN) == shown


@pytest.mark.parametrize("length", range(170, 206))
def test_an_excerpt_the_marks_make_too_long_says_its_size(length):
    """The body is under the limit, the mark in place of its short value is
    longer than the value: what was cut is said (#569)."""
    head, tail = "PGPASSWORD=Zq9x ", " the-end"
    body = head + ("ab " * 70)[: length - len(head + tail)] + tail
    excerpt = synchronizer_module._body_excerpt(body.encode(), True, TOKEN)
    assert "Zq9x" not in excerpt
    assert excerpt.endswith((" the-end", f"... ({len(body)} bytes)")), excerpt


@pytest.mark.parametrize("cut", range(-12, 12))
def test_a_credential_cut_by_the_redaction_bound_shows_none_of_it(cut):
    """The text is cut at ERROR_PRE_REDACT_MAX_LEN before it is redacted:
    a credential value cut there, an escape included, still loses all of
    it."""
    value = "abcdefgh\\nijklmnop"
    prefix = '{"x":"' + "y" * (ERROR_PRE_REDACT_MAX_LEN - 26 + cut) + '","password":"'
    body = (prefix + value + '"}').encode()
    excerpt = synchronizer_module._body_excerpt(body, True, TOKEN)
    assert "abcd" not in excerpt and "ijkl" not in excerpt and "mnop" not in excerpt


# Each line, and the part of it that must never show.
CUT_CREDENTIALS = [
    (b"postgres://user:Sup3rS3cretPw@db.example/x", "Sup3rS3cretPw"),
    (b"key = AQBzZXRlY3JldGtleWV4YW1wbGU=", "AQBzZXRlY3JldGtleWV4YW1wbGU"),
    (b"Authorization: Bearer abcDEF123.ghiJKL456", "abcDEF123.ghiJKL456"),
    (b'{"password":"pa ss\\Qm7wXk2z"}', "Qm7wXk2z"),
    (b"token=Zq9xVb7Lm2", "Zq9xVb7Lm2"),
    (b"postgres://user:sample;value@db", "sample;value"),
    (b'Authorization: Token token="Wq4zRt8Yp"', "Wq4zRt8Yp"),
]


# Every shape a review found shown by one way of redacting or another: the
# union hides each, whichever reading catches it.
@pytest.mark.parametrize(
    "line, secret",
    CUT_CREDENTIALS
    + [
        (b"postgres://o'neil:Hx7pQ2vL@db/x", "Hx7pQ2vL"),
        (b'{"msg":"{\\"password\\":\\"Hq\\\\7Zw\\"}"}', "7Zw"),
        (b'{"token":918273645}', "918273645"),
        (b"{'password': 'Kp3 Vz9q'}", "Vz9q"),
        (b'{"key":"AQBzZXRlY3JldGtleWV4YW1wbGU="}', "AQBzZXRlY3JldGtleWV4YW1wbGU"),
        (b'{"Api_Key" : "Ab1 Cd2 Ef3Gh", "n": 1}', "Ef3Gh"),
        (b'Authorization: Token token="Ab1 Cd2 Ef3Gh"', "Ef3Gh"),
        (b'{"secret":"Rv8 Tw5Xy', "Tw5Xy"),
    ],
)
def test_every_reading_s_catch_is_hidden(line, secret):
    excerpt = synchronizer_module._body_excerpt(line, True, TOKEN)
    assert not _shows_part_of(excerpt, secret), excerpt


def test_redact_tracked_is_redact_and_names_what_it_drops():
    """redact_tracked rewrites exactly as redact() does, and the positions
    it reports dropped are the characters redact() does not keep: a key,
    a connection string's scheme and user and the @ after its password
    stay."""
    line = "password=abc postgres://u:pw@db Bearer tok123 a@example.com"
    rewritten, dropped = redact_tracked(line)
    assert rewritten == redact(line)
    kept = "".join(char for at, char in enumerate(line) if at not in dropped)
    assert kept == "password postgres://u:@db  "


@pytest.mark.parametrize(
    "line",
    [
        "postgres://token:pw@host1,host2/db",
        "key = AQBzZXRlY3JldGtleWV4YW1wbGU= token: x",
        "x" * 50 + " eyJa.b.c AKIA" + "A" * 16 + " Authorization: Bearer q",
        "-----BEGIN RSA PRIVATE KEY----- password=1 user@example.org",
        "",
    ],
)
def test_redact_tracked_rewrites_as_redact(line):
    assert redact_tracked(line)[0] == redact(line)


def test_redact_tracked_matches_redact_on_random_text():
    rng = random.Random(288)
    words = [
        "password=",
        "token:",
        "key = ",
        "Bearer ",
        "postgres://",
        "u:",
        "@",
        "db",
        "AQBzZXRlY3JldGtleWV4",
        "eyJ",
        ".",
        "AKIA",
        "A" * 16,
        " ",
        '"',
        "'",
        "x@y.io",
        "/",
        "=",
        "secret",
        ",",
        "-----BEGIN PRIVATE KEY-----",
    ]
    for _ in range(500):
        line = "".join(rng.choice(words) for _ in range(rng.randrange(1, 30)))
        assert redact_tracked(line)[0] == redact(line), line


def test_a_credential_redact_drops_behind_a_label_is_hidden():
    """redact() runs its rules in order on the text the previous ones left:
    a connection string whose user is `token` loses the rest of the line to
    the generic rule, and so does the excerpt."""
    excerpt = synchronizer_module._body_excerpt(
        b"postgres://token:pw@host1,host2/db", True, TOKEN
    )
    assert "host2" not in excerpt and "pw" not in excerpt


def test_the_start_of_a_credential_the_token_ends_is_not_shown():
    """The scan ends inside the request's token, which ends a password: the
    part of the password before the token is not shown, the marker is."""
    line = b"postgres://user:Pq7" + TOKEN.encode() + b"@db"
    body = b" " * (ERROR_BODY_SCAN - 30) + line
    excerpt = synchronizer_module._body_excerpt(body, True, TOKEN)
    assert "Pq7" not in excerpt
    assert excerpt.startswith("[REDACTED]")


def test_no_credential_shows_in_random_bodies():
    """Credentials of every shape at random places, near the scan's end
    and redact()'s bound included: no 4-character piece of one shows."""
    rng = random.Random(4096)
    shapes = [
        ("postgres://user:{s}@db/x", "{s}"),
        ("key = AQB{s}{s}", "AQB{s}{s}"),  # cephx: 20 characters or more
        ("Authorization: Bearer {s}", "{s}"),
        ('Authorization: Token token="Ab {s}"', "{s}"),
        ('{{"password":"pa ss\\\\{s} yy"}}', "{s}"),
        ("{{'secret': 'q {s}'}}", "{s}"),
        ('{{"token":{s}}}', "{s}"),
        ('{{"msg":"{{\\"pwd\\":\\"v {s}\\"}}"}}', "{s}"),
        ("password={s}", "{s}"),
    ]
    for _ in range(400):
        template, shown = rng.choice(shapes)
        # `;` only where a password may hold it: not in base64 (cephx), a
        # bearer token (token68) or a JSON number.
        bare = "AQB" in template or "Bearer" in template or ":{s}}" in template
        alphabet = "BCDFGHJKMNPQRTVWXZ2345679" + ("" if bare else ";")
        value = "".join(rng.choice(alphabet) for _ in range(10))
        line = template.format(s=value).encode()
        secret = shown.format(s=value)
        where = rng.choice([ERROR_BODY_SCAN, ERROR_PRE_REDACT_MAX_LEN, 300])
        lead = rng.choice([b" ", b"y", b"ab "])
        size = max(0, where - rng.randrange(0, len(line) + 4))
        # A blank before the line: redact() itself reads no label glued to
        # the word before it (`\\bkey`).
        body = (lead * size)[: max(0, size - 1)] + b" " + line
        body += rng.choice([b"", b" tail", b"}"])
        excerpt = synchronizer_module._body_excerpt(body, rng.random() < 0.8, TOKEN)
        assert not _shows_part_of(excerpt, secret), (body[-80:], excerpt)


def _shows_part_of(excerpt, secret):
    return any(secret[i:][:4] in excerpt for i in range(len(secret) - 3))


@pytest.mark.parametrize("line, secret", CUT_CREDENTIALS)
def test_a_credential_cut_by_the_scan_shows_none_of_it(line, secret):
    """Wherever the 4096-byte scan cuts a credential (after blanks the
    collapse removes), what is left of it is not shown."""
    for offset in range(len(line) + 2):
        body = b" " * (ERROR_BODY_SCAN - offset) + line + b" tail"
        excerpt = synchronizer_module._body_excerpt(body, True, TOKEN)
        assert not _shows_part_of(excerpt, secret), (offset, excerpt)


@pytest.mark.parametrize("line, secret", CUT_CREDENTIALS)
def test_a_credential_cut_by_the_redaction_bound_shows_none_of_its_part(line, secret):
    """Wherever redact()'s 2000-character bound cuts a credential, what is
    left of it is not shown."""
    for offset in range(len(line) + 2):
        lead = b"y" * (ERROR_PRE_REDACT_MAX_LEN - offset - 1) + b" "
        excerpt = synchronizer_module._body_excerpt(lead + line + b" tail", True, TOKEN)
        assert not _shows_part_of(excerpt, secret), (offset, excerpt)


def test_text_without_blanks_is_still_shown_when_cut():
    """Only a run of printable ASCII can be a cut credential: a long text
    in a script written without spaces is still shown."""
    excerpt = synchronizer_module._body_excerpt("\u63a5".encode() * 1500, True, TOKEN)
    assert excerpt.startswith("\\u63a5\\u63a5")


@pytest.mark.parametrize("start", range(4080, 4100))
@pytest.mark.parametrize("lead", [b" ", b"a", "\u63a5".encode()])
def test_no_part_of_the_token_shows_near_the_scan_end(start, lead):
    """Whatever comes before it (a multi-byte character cut by the scan
    included), the token the request carried never shows, not even a
    part of it."""
    body = lead * (start // len(lead)) + TOKEN.encode() + b" tail"
    excerpt = synchronizer_module._body_excerpt(body, True, TOKEN)
    parts = {TOKEN[i:][:4] for i in range(len(TOKEN) - 3)}
    assert not any(part in excerpt for part in parts)


@patch.object(Synchronizer, "get_conn")
def test_an_error_body_is_read_bounded_and_an_undrained_connection_dropped(
    mock_get_conn,
):
    """Only ERROR_BODY_READ_MAX + 1 bytes of an error answer are read; a
    response that still holds more is not drained, so its connection cannot
    serve the next attempt and is discarded."""
    conns = []

    def make():
        conn = MagicMock()
        response = MagicMock()
        response.status = 502
        response.read.return_value = b"x " * 40000
        response.isclosed.return_value = False
        conn.getresponse.return_value = response
        conns.append(conn)
        return conn

    mock_get_conn.side_effect = make
    sync = make_synchronizer()
    sync.config["request_options"]["retry"] = 2
    with patch.object(synchronizer_module, "log") as mock_log:
        assert sync._post("/collect", {"data": 1}) is None

    assert mock_get_conn.call_count == 2
    for conn in conns:
        conn.getresponse.return_value.read.assert_called_once_with(
            synchronizer_module.ERROR_BODY_READ_MAX + 1
        )
        conn.close.assert_called_once_with()
    assert _attempt_lines(mock_log)[0].endswith("... (over 80000 bytes)")
    assert sync._conn_local.failure == "answer"


@patch.object(Synchronizer, "get_conn")
def test_the_excerpt_drops_the_token_the_request_carried(mock_get_conn):
    """Another thread may swap the token while the request is in flight (the
    collection loop's config fetch): the body echoing the token the request
    carried must still be scrubbed of it."""
    old, new = "11111111-2222-3333-4444-555555555555", "new-token"
    conn = _error_conn(401, f"bad bearer {old}".encode())
    sync = make_synchronizer()
    sync.token = old
    sync.config["request_options"]["retry"] = 1

    def swap(*args, **kwargs):
        sync.token = new

    conn.request.side_effect = swap
    mock_get_conn.return_value = conn
    with patch.object(synchronizer_module, "log") as mock_log:
        assert sync._post("/collect", {"data": 1}) is None
    (line,) = _attempt_lines(mock_log)
    assert old not in line and line.endswith("HTTP 401: bad bearer [REDACTED]")


@patch.object(Synchronizer, "get_conn")
def test_a_body_ended_by_the_close_reads_whole_but_drops_the_connection(
    mock_get_conn,
):
    conn = _error_conn(503, b"gone")
    response = conn.getresponse.return_value
    response.isclosed.return_value = False
    response.length = None
    response.chunked = False
    mock_get_conn.return_value = conn
    sync = make_synchronizer()
    sync.config["request_options"]["retry"] = 1
    with patch.object(synchronizer_module, "log") as mock_log:
        assert sync._post("/collect", {"data": 1}) is None
    assert _attempt_lines(mock_log)[0].endswith("HTTP 503: gone")
    conn.close.assert_called_once_with()


def _raw_http_conn(*responses):
    """A real http.client connection over a socketpair whose peer has already
    written *responses*: what _post reads is what http.client parses. (One
    response per connection: http.client's buffered reader reads ahead.)"""
    ours, theirs = socket.socketpair()
    theirs.sendall(b"".join(responses))
    theirs.shutdown(socket.SHUT_WR)
    conn = http.client.HTTPConnection("api.fivenines.io", timeout=5)
    conn.sock = ours
    conn.auto_open = 0
    return conn, theirs


def _response(status, body, headers=b""):
    return f"HTTP/1.1 {status} X\r\n".encode() + headers + b"\r\n" + body


# Value: protects=the drained/undrained decision against the REAL
# http.client: a Content-Length or chunked error body read whole keeps the
# connection for the next attempt, one past ERROR_BODY_READ_MAX drops it;
# fails_when=read(amt)/isclosed() do not mean what _post assumes;
# why_new=the other tests force isclosed() on a MagicMock; seam=get_conn
# returns a connection over a socketpair; no_claim=TLS, proxies.
@pytest.mark.parametrize(
    "first, kept",
    [
        (_response(503, b"down", b"Content-Length: 4\r\n"), True),
        (
            _response(
                503, b"4\r\ndown\r\n0\r\n\r\n", b"Transfer-Encoding: chunked\r\n"
            ),
            True,
        ),
        (
            _response(
                502,
                b"x" * (synchronizer_module.ERROR_BODY_READ_MAX + 10),
                f"Content-Length: {synchronizer_module.ERROR_BODY_READ_MAX + 10}"
                "\r\n".encode(),
            ),
            False,
        ),
    ],
    ids=["content-length", "chunked", "over-the-read-cap"],
)
def test_error_bodies_through_the_real_http_client(first, kept):
    conn, peer = _raw_http_conn(first)
    sync = make_synchronizer()
    sync.config["request_options"]["retry"] = 1
    try:
        with patch.object(Synchronizer, "get_conn", return_value=conn), patch.object(
            synchronizer_module, "log"
        ) as mock_log:
            assert sync._post("/collect", b"x") is None
        # Kept: cached for the next attempt, its socket open. Dropped: closed.
        assert sync._has_cached_conn() is kept
        assert (conn.sock is not None) is kept
        assert "HTTP 5" in _attempt_lines(mock_log)[0]
    finally:
        peer.close()
        if conn.sock is not None:
            conn.sock.close()


@patch.object(Synchronizer, "get_conn")
def test_a_non_utf8_error_body_keeps_the_healthy_connection(mock_get_conn):
    """The body was drained whatever its bytes: an HTTP error status, so the
    cached connection is kept rather than one reconnect per retry."""
    mock_get_conn.return_value = _error_conn(503, b"\xff")
    sync = make_synchronizer()
    with patch.object(synchronizer_module, "log"):
        assert sync._post("/collect", {"data": 1}) is None
    assert mock_get_conn.call_count == 1
    assert sync._conn_local.failure == "answer"


@patch.object(Synchronizer, "get_conn", return_value=None)
def test_post_connection_failure(mock_get_conn):
    sync = make_synchronizer()
    result = sync._post("/test", {"data": 1})
    assert result is None


@patch.object(Synchronizer, "get_conn")
def test_post_stops_on_stop_event(mock_get_conn):
    sync = make_synchronizer()
    mock_conn = MagicMock()
    mock_response = MagicMock()
    mock_response.status = 500
    mock_response.read.return_value = b"error"
    mock_conn.getresponse.return_value = mock_response
    # The stop comes during the first attempt.
    mock_get_conn.side_effect = lambda: sync._stop_event.set() or mock_conn

    result = sync._post("/test", {"data": 1})
    assert result is None
    # Should break after first retry since stop_event is set
    assert mock_get_conn.call_count == 1


# --- _swap_token ---


@patch("fivenines_agent.synchronizer.config_dir", return_value="/tmp/test-config")
def test_swap_token_success(mock_config_dir, tmp_path):
    sync = make_synchronizer()
    token_file = tmp_path / "TOKEN"
    mock_config_dir.return_value = str(tmp_path)

    sync._swap_token("new-token-123")
    assert sync.token == "new-token-123"
    assert token_file.read_text() == "new-token-123"


@patch("fivenines_agent.synchronizer.config_dir")
def test_swap_token_permission_error(mock_config_dir, tmp_path):
    """The write goes through state_file.replace_file: patch that name in the
    synchronizer, never os.open, which is the whole process's (a refused
    os.open also reached tempfile.mkstemp, which on Windows retried it up to
    TMP_MAX: the Windows CI of #427 hung here)."""
    mock_config_dir.return_value = str(tmp_path)
    sync = make_synchronizer()
    with patch(
        "fivenines_agent.synchronizer.replace_file",
        side_effect=PermissionError("denied"),
    ):
        sync._swap_token("new-token-456")
    # Token should still be updated in memory
    assert sync.token == "new-token-456"


@patch("fivenines_agent.synchronizer.config_dir")
def test_swap_token_generic_error(mock_config_dir, tmp_path):
    mock_config_dir.return_value = str(tmp_path)
    sync = make_synchronizer()
    with patch(
        "fivenines_agent.synchronizer.replace_file", side_effect=OSError("disk full")
    ):
        sync._swap_token("new-token-789")
    # Token should still be updated in memory
    assert sync.token == "new-token-789"


# Value: protects=a token the server sends that is not one word of the token
# alphabet (whitespace, a quote, an empty or overlong string, a non-string)
# never reaches the TOKEN file nor the in-memory token, which the Windows
# update bootstrap passes to msiexec; fails_when=_swap_token writes the value
# unchecked; why_new=the other swap tests only send valid tokens;
# seam=config_dir on tmp_path; no_claim=the server's own token format.
@pytest.mark.parametrize(
    "bad",
    ["tok en", 'tok"en', "tok\nen", "", "a" * 257, None, 123, "t\u00e9"],
    ids=["space", "quote", "newline", "empty", "long", "none", "int", "non_ascii"],
)
@patch("fivenines_agent.synchronizer.config_dir")
def test_swap_token_refuses_a_token_outside_the_alphabet(
    mock_config_dir, tmp_path, bad
):
    mock_config_dir.return_value = str(tmp_path)
    (tmp_path / "TOKEN").write_text("old-token")
    sync = make_synchronizer()
    before = sync.token
    sync._swap_token(bad)
    assert sync.token == before
    assert (tmp_path / "TOKEN").read_text() == "old-token"


@pytest.mark.parametrize(
    "good",
    ["0f8fad5b-d9cb-469f-a165-70867728950e", "a" * 64, "A.b_c-9", "a" * 256],
)
def test_valid_token_accepts_server_token_shapes(good):
    assert valid_token(good)


# --- send_metrics ---


@patch.object(Synchronizer, "_post")
def test_send_metrics_updates_config(mock_post):
    sync = make_synchronizer()
    mock_post.return_value = {"config": {"enabled": True, "interval": 30}}

    sync.send_metrics({"test": True})
    # Installed with the current request_options: the answer carries none
    # (#286).
    assert sync.config == {
        "enabled": True,
        "interval": 30,
        "request_options": make_synchronizer().config["request_options"],
    }


@patch.object(Synchronizer, "_post")
def test_send_metrics_no_update_on_none(mock_post):
    sync = make_synchronizer()
    original_config = sync.config.copy()
    mock_post.return_value = None

    sync.send_metrics({"test": True})
    assert sync.config == original_config


# Value: protects=issue #247 on every path: a 200 /collect answer that is not
# an object with a config object is logged and ignored, the current config
# and token kept, never raised; fails_when=send_metrics indexes the answer
# unchecked, or applies a token or a non-dict config from it; why_new=the
# run() test only proves the sender survives, and the startup fetch from the
# collection loop (get_config) has no _isolated around it; seam=_post mocked;
# no_claim=the answer of a real proxy.
@pytest.mark.parametrize(
    "answer",
    [{"status": "ok"}, [], "maintenance", {"config": "x"}, {"token": "t"}],
    ids=["no_config", "list", "string", "config_not_dict", "token_only"],
)
@patch.object(Synchronizer, "_swap_token")
@patch.object(Synchronizer, "_post")
def test_send_metrics_ignores_a_200_that_is_not_a_config(mock_post, mock_swap, answer):
    sync = make_synchronizer()
    original_config = sync.config.copy()
    mock_post.return_value = answer

    with patch.object(synchronizer_module, "log") as mock_log:
        sync.send_metrics({"test": True})

    assert sync.config == original_config
    mock_swap.assert_not_called()
    mock_log.assert_called_once_with(
        "Synchronizer Error: /collect answered 200 without a config; "
        "keeping the current one",
        "error",
    )


@patch.object(Synchronizer, "get_conn")
def test_get_config_at_startup_survives_a_200_that_is_not_a_config(mock_get_conn):
    """The collection loop's startup fetch (get_config while enabled is still
    None) reaches send_metrics with no _isolated around it: a proxy answering
    200 {"status": "ok"} must leave enabled at None (the loop retries), not
    raise KeyError out of Agent.run (#247)."""
    sync = make_synchronizer()
    sync.config["enabled"] = None
    mock_get_conn.return_value = _ok_conn({"status": "ok"})

    config = sync.get_config()

    assert config["enabled"] is None
    assert not sync._config_fetch_lock.locked()


@patch("fivenines_agent.synchronizer.config_dir")
@patch.object(Synchronizer, "get_conn")
def test_collect_response_token_is_persisted_and_used_next(
    mock_get_conn, mock_config_dir, tmp_path
):
    """The enrollment answer carries the per-host token: it is written to
    TOKEN, the new config is applied, and the NEXT request authenticates with
    the new token."""
    mock_config_dir.return_value = str(tmp_path)
    new_config = {
        "enabled": True,
        "interval": 30,
        "request_options": {"timeout": 5, "retry": 3, "retry_interval": 0},
    }
    conn = _ok_conn(
        {"token": "per-host-token", "config": new_config},
        {"config": new_config},
    )
    mock_get_conn.return_value = conn
    sync = make_synchronizer()
    sync.token = "enroll"

    sync.send_metrics({"get_config": True})

    assert sync.token == "per-host-token"
    assert (tmp_path / "TOKEN").read_text() == "per-host-token"
    assert sync.config == new_config
    first_headers = conn.request.call_args_list[0].args[3]
    assert first_headers["Authorization"] == "Bearer enroll"

    sync.send_metrics(serialize_payload({"tick": 1}))

    second_headers = conn.request.call_args_list[1].args[3]
    assert second_headers["Authorization"] == "Bearer per-host-token"


@patch.object(Synchronizer, "_swap_token")
@patch.object(Synchronizer, "_post")
def test_collect_response_without_token_keeps_the_token(mock_post, mock_swap):
    mock_post.return_value = {"config": {"enabled": False}}
    sync = make_synchronizer()
    sync.token = "enroll"
    sync.send_metrics({"x": 1})
    mock_swap.assert_not_called()
    assert sync.token == "enroll"
    assert sync.config == {
        "enabled": False,
        "request_options": make_synchronizer().config["request_options"],
    }


# --- run(): the queue drain ---


@patch.object(Synchronizer, "_fetch_config_once")
@patch.object(Synchronizer, "send_metrics")
def test_run_sends_each_payload_and_skips_the_wakeup_sentinel(mock_send, mock_fetch):
    """run() fetches the config, then sends every queued payload in order and
    marks it done. None (what _cleanup puts to wake a blocked get()) is not a
    payload: it is neither sent nor marked done. stop() ends the loop at the
    next check."""
    sync = make_synchronizer()
    first, second = serialize_payload({"tick": 1}), serialize_payload({"tick": 2})
    # A list side effect: one get() too many raises StopIteration instead of
    # blocking the test forever.
    sync.queue.get.side_effect = [first, None, second]

    def send(data):
        if data == second:
            sync.stop()

    mock_send.side_effect = send

    sync.run()

    mock_fetch.assert_called_once_with()
    assert mock_send.call_args_list == [call(first), call(second)]
    assert sync.queue.get.call_count == 3
    assert sync.queue.task_done.call_count == 2
    assert sync._stop_event.is_set()


# Value: protects=the synchronizer thread, the agent's only sender, outlives a
# send that raises; ended, it left a live process collecting into a queue
# nobody drained, which no supervisor restarts; fails_when=run() lets an
# exception from send_metrics or the startup fetch out, stops marking payloads
# done, or drops the error without a line; why_new=every run() test had sends
# that returned; seam=send_metrics and _fetch_config_once raise;
# no_claim=which exceptions a send can raise (any is caught).
@patch.object(Synchronizer, "_fetch_config_once")
@patch.object(Synchronizer, "send_metrics")
def test_run_outlives_a_send_that_raises(mock_send, mock_fetch):
    sync = make_synchronizer()
    first, second = serialize_payload({"tick": 1}), serialize_payload({"tick": 2})
    sync.queue.get.side_effect = [first, second]
    mock_fetch.side_effect = KeyError("request_options")

    def send(data):
        if data == first:
            raise RuntimeError("boom \u63a5\nforged")
        sync.stop()

    mock_send.side_effect = send

    with patch.object(synchronizer_module, "log") as mock_log:
        sync.run()

    assert mock_send.call_args_list == [call(first), call(second)]
    assert sync.queue.task_done.call_count == 2
    assert mock_log.call_args_list == [
        call(
            "Synchronizer Error: startup config fetch failed (the collection "
            "loop fetches again): KeyError: 'request_options'",
            "error",
        ),
        call(
            "Synchronizer Error: payload dropped: RuntimeError: boom \\u63a5 forged",
            "error",
        ),
    ]


# Value: protects=issue #273's path end to end: a connect refused with a
# Windows error message in a language the service's code page lacks is logged
# by the retry loop, and the send returns instead of raising out of the
# except block; fails_when=log() raises UnicodeEncodeError on a strict
# stdout; why_new=no synchronizer test logged to a stream that cannot encode
# its line; seam=sys.stdout is a cp1252 strict TextIOWrapper, get_conn
# raises; no_claim=the stream WinSW gives the agent on a real host.
def test_send_with_a_localized_os_error_on_a_strict_stdout(monkeypatch):
    monkeypatch.delenv("LOG_LEVEL", raising=False)
    stream = io.TextIOWrapper(
        io.BytesIO(), encoding="cp1252", errors="strict", newline="\n"
    )
    monkeypatch.setattr(sys, "stdout", stream)
    sync = make_synchronizer()
    sync.config["request_options"]["retry"] = 1
    winerror = OSError("[WinError 10060] \u63a5\u7d9a\u6e08\u307f")

    with patch.object(Synchronizer, "get_conn", side_effect=winerror):
        assert sync.send_metrics(serialize_payload({"tick": 1})) is None

    stream.flush()
    # log_safe already escapes the message (#288); log() would otherwise.
    assert (
        b"Synchronizer Error: attempt 1 of 1 on /collect failed: "
        b"[WinError 10060] \\u63a5\\u7d9a"
    ) in (stream.buffer.getvalue())


# Value: protects=the sender outlives a failed send whose error line cannot be
# written at all (stdout on a full disk or a closed pipe), not only one it
# cannot encode (adversarial review: _isolated logs outside its try);
# fails_when=log() lets an OSError out of _isolated's except; why_new=the
# other run() tests replace log() or only raise UnicodeEncodeError;
# seam=none; no_claim=a real full disk (a stub stdout raises OSError).
@patch.object(Synchronizer, "_fetch_config_once")
@patch.object(Synchronizer, "send_metrics")
def test_run_outlives_a_send_that_raises_on_an_unwritable_stdout(
    mock_send, mock_fetch, monkeypatch
):
    class _FullDisk:
        errors = "strict"

        def write(self, text):
            raise OSError(28, "No space left on device")

        def flush(self):
            pass

    monkeypatch.delenv("LOG_LEVEL", raising=False)
    monkeypatch.setattr(sys, "stdout", _FullDisk())
    sync = make_synchronizer()
    first, second = serialize_payload({"tick": 1}), serialize_payload({"tick": 2})
    sync.queue.get.side_effect = [first, second]

    def send(data):
        if data == first:
            raise RuntimeError("boom")
        sync.stop()

    mock_send.side_effect = send

    sync.run()

    assert mock_send.call_args_list == [call(first), call(second)]
    assert sync.queue.task_done.call_count == 2


# Value: protects=issue #247: a 200 /collect answer that is not a config
# (a proxy or maintenance page answering {"status": "ok"}, or a JSON list)
# costs that payload, not the sender, and the current config is kept;
# fails_when=send_metrics' KeyError/TypeError leaves run(), or the config is
# replaced by the bad answer; why_new=every other run() test mocks
# send_metrics; seam=get_conn returns a stub connection; no_claim=a real
# proxy's answer.
@pytest.mark.parametrize("body", [{"status": "ok"}, []], ids=["no_config", "list"])
@patch.object(Synchronizer, "_fetch_config_once")
def test_run_outlives_a_collect_answer_without_config(mock_fetch, body):
    sync = make_synchronizer()
    first, second = serialize_payload({"tick": 1}), serialize_payload({"tick": 2})
    sync.queue.get.side_effect = [first, second]
    good = {
        "config": {
            "enabled": True,
            "interval": 30,
            "request_options": {"timeout": 5, "retry": 3, "retry_interval": 0},
        }
    }
    conn = _ok_conn(body, good)
    original = dict(sync.config)

    def stop_after_second(*args, **kwargs):
        if conn.request.call_count == 2:
            sync.stop()

    conn.request.side_effect = stop_after_second

    with patch.object(Synchronizer, "get_conn", return_value=conn):
        sync.run()

    assert conn.request.call_count == 2
    assert sync.queue.task_done.call_count == 2
    # The bad answer left the config alone; the next good one replaced it.
    assert original != good["config"]
    assert sync.config == good["config"]


# --- send_packages ---


@patch.object(Synchronizer, "_post")
def test_send_packages_success(mock_post):
    sync = make_synchronizer()
    mock_post.return_value = {"status": "queued"}

    scan_data = {
        "distro": "debian",
        "packages_hash": "abc123",
        "packages": [{"name": "openssl", "version": "3.0"}],
    }
    result = sync.send_packages(scan_data)
    assert result == {"status": "queued"}
    mock_post.assert_called_once_with("/packages", scan_data)


@patch.object(Synchronizer, "_post")
def test_send_packages_failure(mock_post):
    sync = make_synchronizer()
    mock_post.return_value = None

    result = sync.send_packages({"distro": "debian", "packages": []})
    assert result is None


# --- send_systemd_inventory ---


@patch.object(Synchronizer, "_post")
def test_send_systemd_inventory_success(mock_post):
    sync = make_synchronizer()
    mock_post.return_value = {"status": "queued"}

    inventory = {
        "inventory_hash": "deadbeef",
        "units": {"nginx.service": {"FragmentPath": "/etc/foo"}},
        "version": 252,
        "cgroup": "v2",
    }
    result = sync.send_systemd_inventory(inventory)
    assert result == {"status": "queued"}
    mock_post.assert_called_once_with("/systemd_inventory", inventory)


@patch.object(Synchronizer, "_post")
def test_send_systemd_inventory_failure(mock_post):
    sync = make_synchronizer()
    mock_post.return_value = None

    result = sync.send_systemd_inventory({"inventory_hash": "x", "units": {}})
    assert result is None


# --- send_image_packages ---


@patch.object(Synchronizer, "_post")
def test_send_image_packages_success(mock_post):
    sync = make_synchronizer()
    mock_post.return_value = {"status": "ok", "accepted": True}

    image_data = {
        "image_id": "sha256:abc",
        "distro": "debian:12",
        "packages_hash": "deadbeef",
        "packages": [{"name": "openssl", "version": "3.0", "ecosystem": None}],
        "errors": [],
    }
    result = sync.send_image_packages(image_data)
    assert result == {"status": "ok", "accepted": True}
    mock_post.assert_called_once_with("/image_packages", image_data)


@patch.object(Synchronizer, "_post")
def test_send_image_packages_failure(mock_post):
    sync = make_synchronizer()
    mock_post.return_value = None

    result = sync.send_image_packages({"image_id": "sha256:x", "packages": []})
    assert result is None


# --- get_config ---


def test_get_config_returns_config_when_enabled():
    sync = make_synchronizer()
    sync.config = {"enabled": True, "interval": 60}
    result = sync.get_config()
    assert result == {"enabled": True, "interval": 60}


@patch.object(Synchronizer, "send_metrics")
def test_get_config_fetches_when_enabled_is_none(mock_send):
    sync = make_synchronizer()
    sync.config = {
        "enabled": None,
        "request_options": {"timeout": 5, "retry": 3, "retry_interval": 0},
    }

    def update_config(data):
        with sync.config_lock:
            sync.config = {"enabled": True, "interval": 30}

    mock_send.side_effect = update_config

    result = sync.get_config()
    mock_send.assert_called_once_with({"get_config": True})
    assert result == {"enabled": True, "interval": 30}


@patch.object(Synchronizer, "send_metrics")
def test_get_config_reads_under_lock(mock_send):
    """get_config always reads config under the lock, not outside it."""
    sync = make_synchronizer()
    sync.config = {"enabled": False, "interval": 60}

    # Acquire the lock to prove get_config waits for it
    sync.config_lock.acquire()
    import threading

    results = []

    def call_get_config():
        results.append(sync.get_config())

    t = threading.Thread(target=call_get_config)
    t.start()
    # Give the thread a moment to block
    t.join(timeout=0.1)
    assert t.is_alive()  # Thread should be blocked on the lock

    sync.config_lock.release()
    t.join(timeout=1)
    assert not t.is_alive()
    assert results[0] == {"enabled": False, "interval": 60}


# --- get_conn certifi fallback ---


@patch("fivenines_agent.synchronizer.api_url", return_value="api.fivenines.io")
@patch("fivenines_agent.synchronizer.certifi")
@patch("fivenines_agent.synchronizer.os.path.exists", return_value=False)
@patch("fivenines_agent.synchronizer.ssl.create_default_context")
@patch("fivenines_agent.synchronizer.DNSResolver")
def test_get_conn_certifi_fallback(
    mock_resolver, mock_ssl, mock_exists, mock_certifi, mock_api_url
):
    """When certifi bundle file doesn't exist, fall back to system CAs."""
    synchronizer_module._ssl_context = None  # reset the process-wide cache
    sync = make_synchronizer()
    mock_certifi.where.return_value = "/nonexistent/cacert.pem"
    mock_resolver_instance = MagicMock()
    mock_resolver_instance.resolve.return_value = []
    mock_resolver.return_value = mock_resolver_instance

    sync.get_conn()

    # ssl.create_default_context should be called without cafile
    mock_ssl.assert_called_once_with()


@patch("fivenines_agent.synchronizer.api_url", return_value="api.fivenines.io")
@patch("fivenines_agent.synchronizer.certifi")
@patch("fivenines_agent.synchronizer.os.path.exists", return_value=True)
@patch("fivenines_agent.synchronizer.ssl.create_default_context")
@patch("fivenines_agent.synchronizer.DNSResolver")
def test_get_conn_certifi_exists(
    mock_resolver, mock_ssl, mock_exists, mock_certifi, mock_api_url
):
    """When certifi bundle exists, use it as cafile."""
    synchronizer_module._ssl_context = None  # reset the process-wide cache
    sync = make_synchronizer()
    mock_certifi.where.return_value = "/path/to/cacert.pem"
    mock_resolver_instance = MagicMock()
    mock_resolver_instance.resolve.return_value = []
    mock_resolver.return_value = mock_resolver_instance

    sync.get_conn()

    # ssl.create_default_context should be called with cafile
    mock_ssl.assert_called_once_with(cafile="/path/to/cacert.pem")


_real_create_default_context = ssl.create_default_context


def _context_with_a_lower_default_floor(*args, **kwargs):
    """A real context whose default floor is BELOW TLS 1.2.

    Python 3.10+ already defaults to TLS 1.2, so asserting the floor of a stock
    context passes with the pin deleted. Lowering it first models the build the
    pin exists for (an interpreter/OpenSSL with an older default) and makes the
    assertion fail unless _get_ssl_context really raises the floor.
    """
    ctx = _real_create_default_context(*args, **kwargs)
    ctx.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
    return ctx


@pytest.mark.parametrize(
    "bundle_exists", [True, False], ids=["certifi-bundle", "system-cas"]
)
def test_ssl_context_pins_tls_floor_on_both_trust_root_branches(bundle_exists):
    """The floor is pinned whichever CA source the build falls back to.

    Real contexts, not mocks: the mocked certifi pair above only checks which
    trust root was loaded, so a pin applied on one branch alone would pass it.
    """
    synchronizer_module._ssl_context = None  # reset the process-wide cache
    with patch(
        "fivenines_agent.synchronizer.os.path.exists", return_value=bundle_exists
    ), patch(
        "fivenines_agent.synchronizer.ssl.create_default_context",
        side_effect=_context_with_a_lower_default_floor,
    ) as build:
        ctx = synchronizer_module._get_ssl_context()

    if bundle_exists:
        build.assert_called_once_with(cafile=synchronizer_module.certifi.where())
    else:
        build.assert_called_once_with()
    assert ctx.minimum_version == ssl.TLSVersion.TLSv1_2
    assert ctx.verify_mode == ssl.CERT_REQUIRED
    assert ctx.check_hostname is True


def test_ssl_context_is_built_once_then_served_pinned_from_cache():
    """The cached context is the pinned one; the CA bundle is parsed once."""
    synchronizer_module._ssl_context = None  # reset the process-wide cache
    with patch(
        "fivenines_agent.synchronizer.ssl.create_default_context",
        side_effect=_context_with_a_lower_default_floor,
    ) as build:
        first = synchronizer_module._get_ssl_context()
        second = synchronizer_module._get_ssl_context()

    assert second is first
    assert build.call_count == 1
    assert second.minimum_version == ssl.TLSVersion.TLSv1_2


class _UnpinnableContext:
    """An SSLContext stand-in whose TLS floor cannot be set."""

    @property
    def minimum_version(self):
        return None

    @minimum_version.setter
    def minimum_version(self, value):
        raise ValueError("unsupported protocol version")


@patch("fivenines_agent.synchronizer.api_url", return_value="api.fivenines.io")
@patch("fivenines_agent.synchronizer.DNSResolver")
def test_context_whose_floor_cannot_be_pinned_is_never_cached_or_dialed(
    mock_resolver, mock_api_url
):
    """A context is published only after its floor is set, so a failed pin
    costs one POST's retries -- never an unpinned context reused for the life
    of the process."""
    synchronizer_module._ssl_context = None  # reset the process-wide cache
    sync = make_synchronizer()

    with patch(
        "fivenines_agent.synchronizer.ssl.create_default_context",
        return_value=_UnpinnableContext(),
    ) as build:
        assert sync._post("/collect", {"data": 1}) is None  # handled, not raised

    assert synchronizer_module._ssl_context is None
    assert build.call_count == 3  # rebuilt on every retry, never served cached
    mock_resolver.return_value.resolve.assert_not_called()  # nothing dialed

    # Once the floor can be set, the next call builds and caches normally.
    ctx = synchronizer_module._get_ssl_context()
    assert ctx.minimum_version == ssl.TLSVersion.TLSv1_2
    assert synchronizer_module._ssl_context is ctx


# --- connection reuse / pre-compressed payloads ---


@patch.object(Synchronizer, "get_conn")
def test_post_reuses_connection_across_requests(mock_get_conn):
    """A successful request leaves the connection cached; the next _post on the
    same thread must NOT redial (no second get_conn call)."""
    sync = make_synchronizer()
    mock_get_conn.return_value = _ok_conn()

    assert sync._post("/a", {"x": 1}) == {"ok": True}
    assert sync._post("/b", {"x": 2}) == {"ok": True}
    assert mock_get_conn.call_count == 1


@patch.object(Synchronizer, "get_conn")
def test_post_stale_reused_connection_rebuilds_for_free(mock_get_conn):
    """A transport error on a REUSED connection (server closed the kept-alive
    socket) rebuilds once without consuming a retry: the request still succeeds
    with retry=1 configured."""
    sync = make_synchronizer()
    sync.config["request_options"]["retry"] = 1
    stale = MagicMock()
    stale.request.side_effect = BrokenPipeError("stale socket")
    sync._conn_local.conn = stale  # simulate a kept-alive conn from a past POST
    mock_get_conn.return_value = _ok_conn()

    assert sync._post("/test", {"x": 1}) == {"ok": True}
    stale.close.assert_called_once()
    assert mock_get_conn.call_count == 1


@patch.object(Synchronizer, "get_conn")
def test_post_http_error_on_reused_connection_counts_as_retry(mock_get_conn):
    """A non-200 on a reused connection is a REAL server-side error: it must
    consume a retry (no free rebuild), or an erroring API would see every
    request doubled."""
    sync = make_synchronizer()
    sync.config["request_options"]["retry"] = 1
    reused = MagicMock()
    response = MagicMock()
    response.status = 500
    response.read.return_value = b"boom"
    reused.getresponse.return_value = response
    sync._conn_local.conn = reused

    assert sync._post("/test", {"x": 1}) is None
    mock_get_conn.assert_not_called()  # retry=1: the reused attempt was the only one


@patch.object(Synchronizer, "get_conn")
def test_a_non_finite_float_is_sent_as_null_on_every_path(mock_get_conn):
    """#447: a dict payload gzipped here (logs, image packages, apt state,
    the config fetch) and a tick serialize_payload queued both send an inf
    or nan as null: json.dumps wrote Infinity/NaN, which the server's strict
    parser refuses, losing the whole payload."""
    # Value: protects=both synchronizer encoders send strict JSON; fails_when=either path keeps json.dumps' default allow_nan; why_new=the agent-loop test covers serialize_payload alone; seam=get_conn; no_claim=the server's parser
    sync = make_synchronizer()
    conn = _ok_conn()
    mock_get_conn.return_value = conn

    def refuse(token):
        raise AssertionError(f"not JSON: {token}")

    def sent(call):
        body = gzip.decompress(call[0][2]).decode("utf-8")
        return json.loads(body, parse_constant=refuse)

    with patch("fivenines_agent.payload_json.log"):
        assert sync._post("/apt_state", {"a": float("nan"), "b": 1.5}) == {"ok": True}
        sync._post("/collect", serialize_payload({"c": [float("-inf"), 2]}))
    first, second = conn.request.call_args_list
    assert sent(first) == {"a": None, "b": 1.5}
    assert sent(second) == {"c": [None, 2]}


@patch.object(Synchronizer, "get_conn")
def test_post_sends_precompressed_bytes_verbatim(mock_get_conn):
    """bytes input (serialize_payload output) is sent as-is: no re-serialization,
    and the body decompresses back to the original payload."""
    sync = make_synchronizer()
    conn = _ok_conn()
    mock_get_conn.return_value = conn

    payload = {"ts": 123, "cpu": [1, 2, 3]}
    blob = serialize_payload(payload)
    assert sync._post("/collect", blob) == {"ok": True}

    body = conn.request.call_args[0][2]
    assert body == blob
    assert json.loads(gzip.decompress(body).decode("utf-8")) == payload
    headers = conn.request.call_args[0][3]
    assert headers["Content-Length"] == str(len(blob))
    # Not a queued tick: no wait to report.
    assert synchronizer_module.QUEUED_MS_HEADER not in headers


@patch.object(Synchronizer, "get_conn")
def test_post_sends_the_queued_time_of_each_attempt(mock_get_conn):
    """#246: a queued payload carries the time since its tick started, in
    whole ms on the monotonic clock, taken again right before every attempt --
    so the retry backoff and a stalled attempt count as waiting too."""
    sync = make_synchronizer()
    clock = [1000.0]
    sent = []
    failed = MagicMock()
    failed.status = 500
    failed.read.return_value = b"busy"
    ok = MagicMock()
    ok.status = 200
    ok.read.return_value = b'{"ok": true}'
    conn = MagicMock()
    conn.getresponse.side_effect = [failed, ok]

    def request(method, endpoint, body, headers):
        # The headers dict is reused across attempts: keep this attempt's value.
        sent.append(headers[synchronizer_module.QUEUED_MS_HEADER])
        clock[0] += 30.0

    conn.request.side_effect = request
    mock_get_conn.return_value = conn

    with patch.object(synchronizer_module.time, "monotonic", lambda: clock[0]):
        result = sync._post("/collect", serialize_payload({}), waiting_since=987.6543)

    assert result == {"ok": True}
    assert sent == ["12345", "42345"]


@patch.object(Synchronizer, "get_conn")
def test_post_never_sends_a_negative_queued_time(mock_get_conn):
    sync = make_synchronizer()
    conn = _ok_conn()
    mock_get_conn.return_value = conn
    with patch.object(synchronizer_module.time, "monotonic", lambda: 5.0):
        sync._post("/collect", serialize_payload({}), waiting_since=6.0)
    assert conn.request.call_args[0][3][synchronizer_module.QUEUED_MS_HEADER] == "0"


@patch.object(Synchronizer, "_post")
def test_send_metrics_sends_a_queued_payload_with_its_tick_start(mock_post):
    """A QueuedPayload is posted as its bytes, with its tick's start;
    a dict (a config fetch) or bare bytes carry none."""
    mock_post.return_value = None
    sync = make_synchronizer()
    blob = serialize_payload({"tick": 1})

    sync.send_metrics(synchronizer_module.QueuedPayload(blob, 12.5))
    sync.send_metrics({"get_config": True})
    sync.send_metrics(blob)

    assert mock_post.call_args_list == [
        call("/collect", blob, waiting_since=12.5, held=ANY),
        call("/collect", {"get_config": True}, waiting_since=None, held=ANY),
        call("/collect", blob, waiting_since=None, held=ANY),
    ]


@patch.object(Synchronizer, "get_conn")
def test_post_counts_a_stale_attempt_and_the_reconnect_as_queued_time(
    mock_get_conn,
):
    """The wait is read after the connect, right before the request: a
    kept-alive socket the server had closed (rebuilt for free) and the
    rebuild's own DNS + TCP + TLS count as waiting too."""
    # Value: protects=queued-ms includes a stale kept-alive attempt and the reconnect (the connect counts); fails_when=the wait is read before _acquire_conn or from start_time; why_new=no test advances the clock inside get_conn or on the stale-rebuild path; seam=none; no_claim=real DNS, TCP or TLS timing
    sync = make_synchronizer()
    header = synchronizer_module.QUEUED_MS_HEADER
    clock = [100.0]
    sent = []

    def stale_request(method, endpoint, body, headers):
        sent.append(headers[header])
        clock[0] += 2.0
        raise BrokenPipeError("stale socket")

    stale = MagicMock()
    stale.request.side_effect = stale_request
    sync._conn_local.conn = stale  # kept alive from a past POST
    fresh = _ok_conn()
    fresh.request.side_effect = lambda method, endpoint, body, headers: sent.append(
        headers[header]
    )

    def reconnect():
        clock[0] += 3.0  # the rebuild's DNS + TCP + TLS
        return fresh

    mock_get_conn.side_effect = reconnect

    with patch.object(synchronizer_module.time, "monotonic", lambda: clock[0]):
        result = sync._post("/collect", serialize_payload({}), waiting_since=90.0)

    assert result == {"ok": True}
    # Queued 10s before the stale attempt, which took 2s; the reconnect, 3s.
    assert sent == ["10000", "15000"]
    stale.close.assert_called_once()


def test_queued_time_travels_under_the_header_the_contracts_name():
    """The server learns the header's name from the shared contract fixtures
    (copied byte for byte to fivenines-server): the one header a queued tick
    adds is the one both freshness rules tell the server to read."""
    # Value: protects=the queued-wait header name the server reads, as both shared contract fixtures publish it; fails_when=QUEUED_MS_HEADER is renamed without the cross-repo contract; why_new=every test reads the name through the constant, so a rename passes; seam=none; no_claim=server-side parsing
    fixtures = os.path.join(os.path.dirname(__file__), "fixtures")
    with open(os.path.join(fixtures, "proxmox_contract_payload.json")) as f:
        proxmox_rule = json.load(f)["backups_contract"]["freshness"]
    with open(os.path.join(fixtures, "pbs_contract_payload.json")) as f:
        pbs_rule = json.load(f)["freshness"]
    sync = make_synchronizer()
    conn = _ok_conn()
    with patch.object(Synchronizer, "get_conn", return_value=conn):
        sync._post("/collect", serialize_payload({}), waiting_since=0.0)
        sync._post("/collect", serialize_payload({}))

    queued, plain = (c.args[3] for c in conn.request.call_args_list)
    (name,) = set(queued) - set(plain)
    whole_name = re.compile(rf"(?<![\w-]){re.escape(name)}(?![\w-])")
    assert whole_name.search(proxmox_rule)
    assert whole_name.search(pbs_rule)


def test_discard_conn_swallows_close_errors():
    sync = make_synchronizer()
    conn = MagicMock()
    conn.close.side_effect = OSError("already closed")
    sync._conn_local.conn = conn
    sync._discard_conn()  # must not raise
    assert sync._has_cached_conn() is False


@patch("fivenines_agent.synchronizer.api_url", return_value="api.fivenines.io")
@patch("fivenines_agent.synchronizer.socket.socket")
@patch("fivenines_agent.synchronizer.DNSResolver")
def test_get_conn_closes_socket_on_failed_connect(
    mock_resolver, mock_socket, mock_api_url
):
    """A socket whose connect fails is closed instead of leaked to the GC."""
    synchronizer_module._ssl_context = None
    sync = make_synchronizer()
    answer = MagicMock()
    answer.address = "192.0.2.1"
    resolver_instance = MagicMock()
    resolver_instance.resolve.return_value = [answer]
    mock_resolver.return_value = resolver_instance
    sock = MagicMock()
    sock.connect.side_effect = OSError("unreachable")
    mock_socket.return_value = sock

    with patch("fivenines_agent.synchronizer._get_ssl_context"):
        assert sync.get_conn() is None
    assert sock.close.call_count == 2  # once per address family attempt


@patch.object(Synchronizer, "get_conn")
def test_post_logs_request_body_only_at_debug_level(mock_get_conn, capsys):
    """The 'Sending request' line str()s the WHOLE payload, so it is gated on
    debug_enabled(): silent at the default level, emitted at debug."""
    mock_get_conn.return_value = _ok_conn()

    sync = make_synchronizer()
    # Pin the level: reading the ambient LOG_LEVEL would make this half fail
    # under `LOG_LEVEL=debug pytest`.
    with patch("fivenines_agent.debug.log_level", return_value="info"):
        sync._post("/quiet", {"marker": "xyz123"})
    assert "Sending request" not in capsys.readouterr().out

    sync = make_synchronizer()
    with patch("fivenines_agent.debug.log_level", return_value="debug"):
        sync._post("/verbose", {"marker": "xyz123"})
    out = capsys.readouterr().out
    assert "Sending request to /verbose" in out
    assert "xyz123" in out


@patch.object(Synchronizer, "get_conn")
def test_precompressed_post_logs_its_size_only_at_debug_level(mock_get_conn, capsys):
    """A pre-compressed /collect body is announced by its size at debug level
    (it is never decompressed to be printed), and not at all otherwise."""
    blob = serialize_payload({"marker": "xyz123"})

    mock_get_conn.return_value = _ok_conn()
    sync = make_synchronizer()
    with patch("fivenines_agent.debug.log_level", return_value="info"):
        assert sync._post("/collect", blob) == {"ok": True}
    assert "Sending request" not in capsys.readouterr().out

    mock_get_conn.return_value = _ok_conn()
    sync = make_synchronizer()
    with patch("fivenines_agent.debug.log_level", return_value="debug"):
        assert sync._post("/collect", blob) == {"ok": True}
    out = capsys.readouterr().out
    assert f"Sending request to /collect: <precompressed {len(blob)} bytes>" in out
    assert "xyz123" not in out


@patch("fivenines_agent.synchronizer.api_url", return_value="api.fivenines.io")
@patch("fivenines_agent.synchronizer.socket.socket")
@patch("fivenines_agent.synchronizer.DNSResolver")
def test_get_conn_swallows_socket_close_errors(
    mock_resolver, mock_socket, mock_api_url
):
    """Best-effort cleanup: a socket whose close() ALSO fails must not turn a
    plain connect failure into a crash."""
    synchronizer_module._ssl_context = None
    sync = make_synchronizer()
    answer = MagicMock()
    answer.address = "192.0.2.1"
    resolver_instance = MagicMock()
    resolver_instance.resolve.return_value = [answer]
    mock_resolver.return_value = resolver_instance
    sock = MagicMock()
    sock.connect.side_effect = OSError("unreachable")
    sock.close.side_effect = OSError("bad fd")
    mock_socket.return_value = sock

    with patch("fivenines_agent.synchronizer._get_ssl_context"):
        assert sync.get_conn() is None  # must not raise
    assert sock.close.call_count == 2  # attempted per address family


def _resolvers_answering(*addresses):
    """Patch dnspython's Resolver: each Resolver() built answers A with the
    next address (a cache hit on the SAME resolver answers the same one) and
    AAAA with nothing. Returns the list of resolvers built."""
    built = []
    queue = list(addresses)

    def make(*args, **kwargs):
        resolver = MagicMock()
        address = queue.pop(0)
        resolver.resolve.side_effect = lambda host, rtype, lifetime=None: (
            [MagicMock(address=address)] if rtype == "A" else []
        )
        built.append(resolver)
        return resolver

    return built, patch(
        "fivenines_agent.dns_resolver.dns.resolver.Resolver", side_effect=make
    )


def _sockets_refusing(*refused):
    """socket.socket() whose connect refuses the given addresses."""

    def make(*args, **kwargs):
        sock = MagicMock()

        def connect(address):
            if address[0] in refused:
                raise ConnectionRefusedError(111, "Connection refused")

        sock.connect.side_effect = connect
        return sock

    return patch("fivenines_agent.synchronizer.socket.socket", side_effect=make)


# Value: protects=an API address that refuses the connection or TLS is
# looked up again on the next connect instead of being reused until its TTL
# ends (#283: a captive portal's answer at boot kept the agent offline, every
# retry a cache hit), while a connect that works keeps the cached answer (no
# lookup per reconnect); fails_when=get_conn leaves the resolver after a
# failed connect, or drops it after a successful one; why_new=no test followed
# the resolver across two get_conn calls; seam=dnspython's Resolver and
# socket.socket; no_claim=real DNS, and dnspython's own TTL handling.
@patch("fivenines_agent.synchronizer.api_url", return_value="api.fivenines.io")
def test_get_conn_forgets_the_answer_of_an_address_that_refused(mock_api_url):
    sync = make_synchronizer()
    built, resolvers = _resolvers_answering("192.0.2.66", "198.51.100.7")
    with resolvers, _sockets_refusing("192.0.2.66"), patch(
        "fivenines_agent.synchronizer._get_ssl_context"
    ):
        assert sync.get_conn() is None
        assert dns_resolver_module._resolver is None
        conn = sync.get_conn()
        assert conn is not None
        # The fresh resolver is kept once its address connected.
        assert dns_resolver_module._resolver is built[1]
        assert sync.get_conn() is not None
    assert len(built) == 2
    assert conn.sock is not None


@patch("fivenines_agent.synchronizer.api_url", return_value="api.fivenines.io")
def test_get_conn_forgets_after_a_failed_family_even_when_another_connects(
    mock_api_url,
):
    """IPv4 refused, IPv6 connects: the agent is online, but the cached A
    answer would cost a failed connect before every later reconnect."""
    sync = make_synchronizer()
    resolver = MagicMock()
    resolver.resolve.side_effect = lambda host, rtype, lifetime=None: [
        MagicMock(address="192.0.2.66" if rtype == "A" else "2001:db8::7")
    ]
    with patch(
        "fivenines_agent.dns_resolver.dns.resolver.Resolver", return_value=resolver
    ), _sockets_refusing("192.0.2.66"), patch(
        "fivenines_agent.synchronizer._get_ssl_context"
    ):
        assert sync.get_conn() is not None
    assert dns_resolver_module._resolver is None


# Value: protects=the chosen policy for a connect that TIMES OUT on a
# resolved address: forgotten like a refusal, since a captive portal or a
# blackholing network times out rather than refuses (an API that answers, even
# an error status, never reconnects); fails_when=a timeout keeps the cached
# answer; why_new=review of #283 asked for the timeout case to be pinned;
# seam=dnspython's Resolver and socket.socket; no_claim=none.
@patch("fivenines_agent.synchronizer.api_url", return_value="api.fivenines.io")
def test_get_conn_forgets_after_a_connect_timeout_too(mock_api_url):
    sync = make_synchronizer()
    resolver = MagicMock()
    resolver.resolve.side_effect = lambda host, rtype, lifetime=None: (
        [MagicMock(address="192.0.2.66")] if rtype == "A" else []
    )
    sock = MagicMock()
    sock.connect.side_effect = TimeoutError("timed out")
    with patch(
        "fivenines_agent.dns_resolver.dns.resolver.Resolver", return_value=resolver
    ), patch("fivenines_agent.synchronizer.socket.socket", return_value=sock), patch(
        "fivenines_agent.synchronizer._get_ssl_context"
    ):
        assert sync.get_conn() is None
    assert dns_resolver_module._resolver is None


# Value: protects=the resolver forgotten after a failed family is the one
# that gave ITS answer: when another thread replaced the module resolver
# between the two families, the new one (which just connected) is kept;
# fails_when=get_conn forgets whatever resolver the last lookup used;
# why_new=review of #283; seam=dnspython's Resolver and socket.socket;
# no_claim=real thread scheduling (the replacement is forced in connect).
@patch("fivenines_agent.synchronizer.api_url", return_value="api.fivenines.io")
def test_get_conn_forgets_only_the_resolver_that_gave_the_failed_address(
    mock_api_url,
):
    sync = make_synchronizer()
    built = []

    def make(*args, **kwargs):
        resolver = MagicMock()
        resolver.resolve.side_effect = lambda host, rtype, lifetime=None: [
            MagicMock(address="192.0.2.66" if rtype == "A" else "2001:db8::7")
        ]
        built.append(resolver)
        return resolver

    def sockets(*args, **kwargs):
        sock = MagicMock()

        def connect(address):
            if address[0] == "192.0.2.66":
                dns_resolver_module._resolver = None  # another thread forgot it
                raise ConnectionRefusedError(111, "Connection refused")

        sock.connect.side_effect = connect
        return sock

    with patch(
        "fivenines_agent.dns_resolver.dns.resolver.Resolver", side_effect=make
    ), patch("fivenines_agent.synchronizer.socket.socket", side_effect=sockets), patch(
        "fivenines_agent.synchronizer._get_ssl_context"
    ):
        assert sync.get_conn() is not None
    assert len(built) == 2
    assert dns_resolver_module._resolver is built[1]


@patch("fivenines_agent.synchronizer.api_url", return_value="api.fivenines.io")
def test_get_conn_keeps_the_resolver_when_nothing_resolved(mock_api_url):
    """No answer at all is the resolver's own failure path (DNSResolver
    forgets on a DNSException); an empty answer connects to nothing."""
    sync = make_synchronizer()
    resolver = MagicMock()
    resolver.resolve.return_value = []
    with patch(
        "fivenines_agent.dns_resolver.dns.resolver.Resolver", return_value=resolver
    ), patch("fivenines_agent.synchronizer._get_ssl_context"):
        assert sync.get_conn() is None
    assert dns_resolver_module._resolver is resolver


def test_acquire_conn_is_per_thread():
    """_post runs concurrently on the synchronizer thread AND the uploader
    threads; http.client connections are not thread-safe, so each thread must
    get its OWN cached connection."""
    import threading

    sync = make_synchronizer()
    conns = []
    with patch.object(
        Synchronizer, "get_conn", side_effect=lambda self: MagicMock(), autospec=True
    ) as gc:
        main_conn = sync._acquire_conn()
        t = threading.Thread(target=lambda: conns.append(sync._acquire_conn()))
        t.start()
        t.join()
    assert conns[0] is not main_conn
    assert gc.call_count == 2


@patch.object(Synchronizer, "get_conn")
def test_post_keeps_connection_after_http_error(mock_get_conn):
    """A non-200 response leaves the connection cached: the body was drained,
    the socket is healthy, and rebuilding per retry would turn an API error
    burst into a fleet-wide reconnect storm."""
    sync = make_synchronizer()
    sync.config["request_options"]["retry"] = 2
    conn = MagicMock()
    response = MagicMock()
    response.status = 503
    response.read.return_value = b"overloaded"
    conn.getresponse.return_value = response
    mock_get_conn.return_value = conn

    assert sync._post("/collect", {"x": 1}) is None
    # Both attempts reused ONE connection: dialed once, never closed.
    assert mock_get_conn.call_count == 1
    assert conn.request.call_count == 2
    conn.close.assert_not_called()
    assert sync._has_cached_conn() is True


@patch("fivenines_agent.synchronizer.api_url", return_value="api.fivenines.io")
@patch("fivenines_agent.synchronizer.socket.socket")
@patch("fivenines_agent.synchronizer.DNSResolver")
def test_get_conn_disables_auto_open(mock_resolver, mock_socket, mock_api_url):
    """The cached connection must never silently reconnect through stdlib
    auto_open (system DNS + system CAs + default port, bypassing the custom
    resolver, the certifi trust root and any custom api_url port). With
    auto_open=0 a server-closed socket raises NotConnected instead, which
    flows into the free stale-connection rebuild."""
    synchronizer_module._ssl_context = None
    sync = make_synchronizer()
    answer = MagicMock()
    answer.address = "192.0.2.1"
    resolver_instance = MagicMock()
    resolver_instance.resolve.return_value = [answer]
    mock_resolver.return_value = resolver_instance
    sock = MagicMock()
    mock_socket.return_value = sock

    with patch("fivenines_agent.synchronizer._get_ssl_context") as ctx:
        ctx.return_value.wrap_socket.return_value = sock
        conn = sync.get_conn()
    assert conn is not None
    assert conn.auto_open == 0


@patch("fivenines_agent.synchronizer.api_url", return_value="api.example.test:8443")
@patch("fivenines_agent.synchronizer.socket.socket")
@patch("fivenines_agent.synchronizer.DNSResolver")
def test_get_conn_dials_the_port_named_in_api_url(
    mock_resolver, mock_socket, mock_api_url
):
    """host:port in API_URL resolves the HOST alone and dials the given port
    (the default is 443), with the host name kept for SNI."""
    answer = MagicMock()
    answer.address = "192.0.2.1"
    mock_resolver.return_value.resolve.return_value = [answer]
    sock = MagicMock()
    mock_socket.return_value = sock
    sync = make_synchronizer()

    with patch("fivenines_agent.synchronizer._get_ssl_context") as ctx:
        ctx.return_value.wrap_socket.return_value = sock
        conn = sync.get_conn()

    mock_resolver.assert_called_once_with("api.example.test")
    sock.connect.assert_called_once_with(("192.0.2.1", 8443))
    ctx.return_value.wrap_socket.assert_called_once_with(
        sock, server_hostname="api.example.test"
    )
    assert isinstance(conn, http.client.HTTPSConnection)
    assert conn.sock is sock


@patch("fivenines_agent.synchronizer.api_url", return_value="localhost:3000")
@patch("fivenines_agent.synchronizer.socket.socket")
@patch("fivenines_agent.synchronizer.DNSResolver")
def test_get_conn_localhost_is_plain_http(mock_resolver, mock_socket, mock_api_url):
    """A localhost API_URL (development) gets a plain HTTP connection with the
    configured timeout: no DNS resolver, no hand-built socket, no TLS. The
    connection is created unconnected (nothing is dialed here)."""
    sync = make_synchronizer()
    sync.config["request_options"]["timeout"] = 7

    conn = sync.get_conn()

    assert type(conn) is http.client.HTTPConnection
    assert (conn.host, conn.port, conn.timeout) == ("localhost", 3000, 7)
    assert conn.sock is None
    mock_resolver.assert_not_called()
    mock_socket.assert_not_called()


@pytest.mark.skipif(
    sys.platform == "win32",
    reason=(
        "POSIX modes are not enforced on Windows (os.fchmod does not even "
        "exist there); the config dir is protected by the MSI's "
        "util:PermissionEx instead. The cross-platform half of this contract "
        "-- that the token is still written when the mode cannot be set -- is "
        "asserted by the companion test below."
    ),
)
@patch("fivenines_agent.synchronizer.config_dir")
def test_swap_token_creates_file_owner_only(mock_config_dir, tmp_path):
    """A freshly-created TOKEN must be 0600 regardless of umask: a reader with
    the token can POST get_config and receive every service credential the
    config carries."""
    import os as os_module

    mock_config_dir.return_value = str(tmp_path)
    sync = make_synchronizer()
    # Pin the umask so the assertion is deterministic: under an ambient 077 a
    # revert to plain open() would false-pass, under an exotic 0277 correct
    # code would false-fail.
    old_umask = os_module.umask(0o022)
    try:
        sync._swap_token("per-host-token")
    finally:
        os_module.umask(old_umask)
    mode = os_module.stat(tmp_path / "TOKEN").st_mode & 0o777
    assert mode == 0o600
    assert (tmp_path / "TOKEN").read_text() == "per-host-token"


@patch("fivenines_agent.synchronizer.config_dir")
def test_swap_token_writes_the_token_where_fchmod_does_not_exist(
    mock_config_dir, tmp_path, monkeypatch
):
    """The one that mattered: on Windows os.fchmod does not exist, and calling
    it unguarded raised AFTER the O_TRUNC open had emptied TOKEN and BEFORE the
    write. The agent logged "Error saving token" and left an EMPTY file, so the
    host lost its credential on the next restart and could not authenticate.

    Reproduced on any platform by removing the attribute; the mode assertion
    above still covers the POSIX side.
    """
    import os as os_module

    monkeypatch.delattr(os_module, "fchmod", raising=False)
    mock_config_dir.return_value = str(tmp_path)
    sync = make_synchronizer()
    sync._swap_token("new-token-123")
    assert sync.token == "new-token-123"
    assert (tmp_path / "TOKEN").read_text() == "new-token-123"


@patch("fivenines_agent.synchronizer.config_dir")
def test_swap_token_permission_error_from_os_open(mock_config_dir, tmp_path):
    """A real EACCES from the temp file's create (state_file's own os.open,
    not the process's) lands in the PermissionError handler, keeps the
    in-memory token and writes nothing."""
    mock_config_dir.return_value = str(tmp_path)
    sync = make_synchronizer()
    real_open = os.open

    def refuse_the_config_dir(path, flags, *args, **kwargs):
        if os.path.dirname(path) == os.path.realpath(str(tmp_path)):
            raise PermissionError(13, "denied")
        return real_open(path, flags, *args, **kwargs)

    with patch.object(state_file.os, "open", refuse_the_config_dir):
        sync._swap_token("tok-perm")
    assert sync.token == "tok-perm"
    assert not (tmp_path / "TOKEN").exists()
