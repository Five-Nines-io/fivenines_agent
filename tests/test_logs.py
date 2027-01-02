"""Tests for Brique A: incident journald capture -> enriched digest.

Pure helpers (redact, fingerprint, severity, build_digest) are tested directly;
_capture_entries has a journalctl of ours; build_capture_bundle injects the entries
seam. No real journald is touched.
"""

import base64
import json
import re
import time

import pytest

from fivenines_agent import logs
from fivenines_agent.journalctl import OutOfTime, Unread
from fivenines_agent.logs import (
    build_capture_bundle,
    build_digest,
    fingerprint,
    redact,
    severity_from_priority,
)
from tests.fake_journalctl import FakeJournalctl
from tests.linear_time import LIMIT, growth

# --- redact (best-effort secret/PII) ---


def test_redact_jwt():
    out = redact("auth eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abc-DEF_123")
    assert "eyJ" not in out and "[REDACTED_JWT]" in out


def test_redact_bearer_token():
    out = redact("Authorization: Bearer sk-aBc123XyZ.tok_456")
    assert "sk-aBc123XyZ" not in out and "[REDACTED]" in out


def test_redact_connection_string_password():
    out = redact("dsn=postgres://app:s3cr3tPass@db.host:5432/main")
    assert "s3cr3tPass" not in out and "[REDACTED]" in out


def test_redact_generic_secret_assignment():
    assert "hunter2" not in redact("password: hunter2")
    assert "tok_abc" not in redact("api_key=tok_abc")


def test_redact_email():
    out = redact("user alice.smith@example.com failed")
    assert "alice.smith@example.com" not in out and "[REDACTED_EMAIL]" in out


def test_redact_aws_key_and_private_key():
    assert "AKIA" not in redact("key AKIAIOSFODNN7EXAMPLE here")
    out = redact("-----BEGIN RSA PRIVATE KEY-----")
    assert "[REDACTED_PRIVATE_KEY]" in out and "BEGIN" not in out


def test_redact_leaves_plain_text_untouched():
    assert redact("connection refused on socket") == "connection refused on socket"


def test_redact_long_opaque_blob():
    # A PEM key body line / long token (>=40 base64 chars) is redacted so
    # multiline / high-entropy secrets don't leave in the digest excerpt.
    body = "MIIEpAIBAAKCAQEA7Yk3v9fVxQzL8mN0pQ4rS6tU8wX1yZ3aB5cD7eF9gH0iJ2kL4m"
    out = redact(f"key material {body} loaded")
    assert body not in out and "[REDACTED_BLOB]" in out


# --- fingerprint ---


def test_fingerprint_same_template_different_numbers_collapses():
    assert fingerprint("timeout after 30s on conn 5") == fingerprint(
        "timeout after 900s on conn 42"
    )


def test_fingerprint_masks_uuid_and_ip():
    a = fingerprint("user 550e8400-e29b-41d4-a716-446655440000 from 10.0.0.1")
    b = fingerprint("user 550e8400-e29b-41d4-a716-446655449999 from 192.168.1.9")
    assert a == b


def test_fingerprint_masks_ipv6():
    a = fingerprint("peer 2001:0db8:85a3:0000:0000:8a2e:0370:7334 closed")
    b = fingerprint("peer fe80:0000:0000:0000:0202:b3ff:fe1e:8329 closed")
    assert a == b


def test_fingerprint_masks_base64_token():
    a = fingerprint("auth token c3VwZXJzZWNyZXQ1MjM0NXZhbHVl rejected")
    b = fingerprint("auth token aGVsbG93b3JsZDk5OTl0b2tlbnh5 rejected")
    assert a == b


def test_fingerprint_keeps_plain_letter_identifiers_distinct():
    # No digit -> not masked as base64, so distinct long identifiers stay distinct
    # (guards against over-collapsing different errors into one fingerprint).
    a = fingerprint("NullPointerException in OrderServiceHandlerFactory")
    b = fingerprint("NullPointerException in PaymentGatewayDispatcher")
    assert a != b


def test_fingerprint_collapses_timestamps_via_digits():
    a = fingerprint("request at 12:34:56 failed")
    b = fingerprint("request at 01:02:03 failed")
    assert a == b


def test_fingerprint_collapses_per_occurrence_secrets():
    # Redact-before-fingerprint: emails/tokens that vary per occurrence collapse
    # to constant markers, so the same error template stays ONE fingerprint
    # instead of fragmenting recurrence/top-N during an incident.
    assert fingerprint("auth failed for alice@corp.com") == fingerprint(
        "auth failed for bob@other.org"
    )
    assert fingerprint("login token=sk_live_aaa rejected") == fingerprint(
        "login token=sk_live_bbb rejected"
    )


def test_fingerprint_different_template_differs():
    assert fingerprint("disk full") != fingerprint("connection refused")


def test_fingerprint_is_deterministic_short_hash():
    fp = fingerprint("oom killed pid 1234")
    assert fp == fingerprint("oom killed pid 9999")
    assert len(fp) == 12


# --- severity_from_priority ---


def test_severity_mapping():
    assert severity_from_priority("0") == "error"
    assert severity_from_priority(3) == "error"
    assert severity_from_priority("4") == "warn"
    assert severity_from_priority("6") == "info"
    assert severity_from_priority(None) == "info"
    assert severity_from_priority("not-a-number") == "info"


# --- build_digest ---


def test_build_digest_counts_and_groups():
    entries = [
        {"priority": "3", "message": "timeout after 1s"},
        {"priority": "3", "message": "timeout after 9s"},  # same fp as above
        {"priority": "4", "message": "cache miss"},
        {"priority": "6", "message": "started ok"},
    ]
    digest, truncated = build_digest(entries)
    assert truncated is False
    assert digest["counts"] == {"error": 2, "warn": 1, "info": 1}
    timeout_fp = [f for f in digest["fingerprints"] if f["count"] == 2][0]
    assert timeout_fp["severity"] == "error"
    assert timeout_fp["count"] == 2


def test_build_digest_excerpt_is_redacted():
    entries = [{"priority": "3", "message": "login token=sk_live_999 rejected"}]
    digest, _ = build_digest(entries)
    assert "sk_live_999" not in digest["fingerprints"][0]["excerpt"]


def test_build_digest_severity_escalates_within_group():
    # Same template seen first as warn (4) then error (3) -> group labelled error.
    entries = [
        {"priority": "4", "message": "db slow on shard 1"},
        {"priority": "3", "message": "db slow on shard 2"},
    ]
    digest, _ = build_digest(entries)
    assert digest["fingerprints"][0]["severity"] == "error"
    assert digest["fingerprints"][0]["count"] == 2


def test_build_digest_truncates_above_cap():
    entries = [
        {"priority": "3", "message": f"distinct error {chr(65 + i)}"} for i in range(60)
    ]
    digest, truncated = build_digest(entries)
    assert truncated is True
    assert len(digest["fingerprints"]) == logs._MAX_FINGERPRINTS


def test_build_digest_empty():
    digest, truncated = build_digest([])
    assert truncated is False
    assert digest == {"counts": {"error": 0, "warn": 0, "info": 0}, "fingerprints": []}


# --- assemble_multiline (E3: single-source assembly BEFORE fingerprint) ---


def _e(msg, prio="6"):
    return {"priority": prio, "message": msg}


def test_multiline_python_traceback_is_one_entry_one_fingerprint():
    """The critical plan test: a stdout-captured Python crash (one journal
    entry per line) collapses to ONE entry -> ONE fingerprint, including the
    final unindented exception line."""
    crash = [
        _e("Traceback (most recent call last):", "3"),
        _e('  File "app.py", line 10, in <module>'),
        _e("    main()"),
        _e('  File "app.py", line 7, in main'),
        _e("    raise ValueError('boom 42')"),
        _e("ValueError: boom 42"),
    ]
    out = logs.assemble_multiline(crash)
    assert len(out) == 1
    assert "ValueError: boom 42" in out[0]["message"]
    # Same crash with different line numbers -> same single fingerprint.
    crash2 = [
        _e("Traceback (most recent call last):", "3"),
        _e('  File "app.py", line 99, in <module>'),
        _e("    main()"),
        _e('  File "app.py", line 55, in main'),
        _e("    raise ValueError('boom 7')"),
        _e("ValueError: boom 7"),
    ]
    (only,) = logs.assemble_multiline(crash2)
    assert fingerprint(only["message"]) == fingerprint(out[0]["message"])


def test_multiline_traceback_terminator_closes_block():
    # The line AFTER the exception terminator is a fresh entry, not merged.
    out = logs.assemble_multiline(
        [
            _e("Traceback (most recent call last):"),
            _e("  File 'x'"),
            _e("KeyError: 'k'"),
            _e("worker restarted"),
        ]
    )
    assert len(out) == 2
    assert out[1]["message"] == "worker restarted"


def test_multiline_java_chain_merges():
    out = logs.assemble_multiline(
        [
            _e("Exception in thread main java.lang.RuntimeException: x", "3"),
            _e("\tat com.app.Main.run(Main.java:10)"),
            _e("Caused by: java.io.IOException: disk"),
            _e("\tat com.app.Disk.read(Disk.java:5)"),
        ]
    )
    assert len(out) == 1
    assert "Caused by" in out[0]["message"]


def test_multiline_severity_escalates_to_worst_line():
    out = logs.assemble_multiline([_e("Exception: x", "4"), _e("\tat frame", "3")])
    assert len(out) == 1
    assert logs.severity_from_priority(out[0]["priority"]) == "error"


def test_multiline_plain_lines_do_not_merge():
    out = logs.assemble_multiline(
        [_e("connection refused"), _e("retrying"), _e("connected")]
    )
    assert len(out) == 3


def test_multiline_leading_continuation_starts_own_group():
    # Window cut mid-traceback: first entry is indented -> becomes its own group.
    out = logs.assemble_multiline([_e("  File 'x'"), _e("KeyError: 'k'")])
    assert len(out) == 2


def test_multiline_cap_bounds_text_but_keeps_grouping():
    entries = [_e("Traceback (most recent call last):")] + [
        _e(f"  frame {i}") for i in range(80)
    ]
    out = logs.assemble_multiline(entries)
    assert len(out) == 1  # grouping never splits past the cap
    # text growth stops at the cap
    assert len(out[0]["message"].splitlines()) == logs._MAX_ASSEMBLED_LINES


# --- _capture_entries ---


@pytest.fixture
def journal(monkeypatch):
    """Puts these lines in the journal, the oldest first."""

    def put(*lines, **more):
        fake = FakeJournalctl(lines, **more)
        monkeypatch.setattr(logs, "_journalctl", fake)
        return fake

    return put


def _line(message, priority="6", **fields):
    return {"PRIORITY": priority, "MESSAGE": message, "_PID": "7", **fields}


def _texts(read):
    return [entry["message"] for entry in read[0]]


def test_capture_entries_applies_multiline_assembly(journal):
    journal(
        _line("Traceback (most recent call last):", "3"),
        _line("  File 'app.py', line 1", "3"),
        _line("TypeError: bad", "3"),
    )
    entries, last_lines = logs._capture_entries("u", None, 100)
    assert len(entries) == 1 and last_lines is None
    assert "TypeError: bad" in entries[0]["message"]


def test_capture_entries_parses_json_skips_garbage(journal):
    fake = journal(
        {"PRIORITY": "3", "MESSAGE": "boom"},
        "",  # blank
        "not json",  # bad
        ["array", "not", "dict"],  # non-dict
        # binary MESSAGE (byte array): decoded, not dropped (mirrors the
        # systemd collector's journal-tail handling)
        {"PRIORITY": "6", "MESSAGE": [104, 105]},
        {"PRIORITY": "6", "MESSAGE": [999999]},  # undecodable
        {"PRIORITY": "6", "MESSAGE": ""},  # empty: skipped
        {"PRIORITY": "4", "MESSAGE": "warn here"},
    )
    before = time.monotonic()
    entries, _ = logs._capture_entries("nginx.service", 1000, 500)
    assert entries == [
        {"priority": "3", "message": "boom"},
        {"priority": "6", "message": "hi"},
        {"priority": "4", "message": "warn here"},
    ]
    assert fake.args == ["-r", "-u", "nginx.service", "--since", "@1000"]
    assert 0 <= fake.time - before - logs._CAPTURE_TIMEOUT < 5


@pytest.mark.parametrize("lines", [1000, 1001, 1100, 1200, 1201, 1202, 2500])
def test_a_capture_keeps_the_last_lines(journal, lines):
    """In the order of time, and it says when it left older ones out."""
    fake = journal(*(_line(f"line {n}") for n in range(lines - 1)), _line("fell", "3"))
    read = logs._capture_entries("u", 1000, 1000)
    kept = min(lines, 1000)
    first = lines - kept
    assert _texts(read) == [f"line {n}" for n in range(first, lines - 1)] + ["fell"]
    assert read[1] == (None if lines == 1000 else 1000)
    # journalctl is left as soon as there are enough.
    assert fake.given == min(lines, 1000 + logs._LINES_BEFORE + 1)
    assert fake.is_left


def test_lines_without_a_text_do_not_hide_the_cut(journal, monkeypatch):
    """Fewer lines than asked have one, and older ones were left out."""
    monkeypatch.setattr(logs, "_LINES_BEFORE", 200)
    journal(*(_line("" if n % 2 else f"line {n}") for n in range(500)))
    entries, last_lines = logs._capture_entries("u", 1000, 200)
    assert last_lines == len(entries) == 200
    journal(*(_line("" if n % 4 else f"line {n}") for n in range(500)))
    entries, last_lines = logs._capture_entries("u", 1000, 200)
    assert last_lines == len(entries) == 100


@pytest.mark.parametrize("cut", range(2, 8))
def test_a_cut_in_the_middle_of_a_key(journal, cut):
    """The first line kept can be any one of the key's, the last one included,
    which nothing but the lines before tells from a word."""
    marks = ["-----%s PRIVATE" % word + " KEY-----" for word in ("BEGIN", "END")]
    body = ["".join(chr(65 + n * k % 26) for n in range(64)) for k in (3, 5, 7)]
    last = "aQ9v" + "ZmFr" + "ZQ=="
    lines = ["start", marks[0], *body, last, marks[1], "ready", "fell"]
    given = [_line(line, "3") for line in lines]
    # Another program of the service writes between them.
    given = [one for line in given for one in (line, _line("other", _PID="8"))]
    journal(*given)
    asked = len(given) - 2 * cut
    read = logs._capture_entries("u", 1000, asked)
    assert read[1] == asked and len(read[0]) == asked
    bundle = build_capture_bundle({"unit": "u"}, _entries_fn=lambda *_: read)
    text = json.dumps(bundle)
    assert not [line for line in [*body, last] if line in text]
    assert bundle["digest"]["last_lines"] == asked and '"fell"' in text


def test_a_key_written_among_hundreds_of_lines_of_others(journal):
    """Its last line is a short one: only its first says what it is."""
    begin, end = ("-----%s PRIVATE" % word + " KEY-----" for word in ("BEGIN", "END"))
    last = "aQ9v" + "ZmFr" + "ZQ=="
    others = [_line(f"other {n}", _PID="8") for n in range(900)]
    journal(_line(begin), *others, _line(last), _line(end), _line("fell", "3"))
    read = logs._capture_entries("u", 1000, 3)
    bundle = build_capture_bundle({"unit": "u"}, _entries_fn=lambda *_: read)
    assert '"fell"' in json.dumps(bundle) and last not in json.dumps(bundle)


TRACE = [
    "Traceback (most recent call last):",
    '  File "a.py", line 3',
    "    run()",
    "ValueError: 12",
]


@pytest.mark.parametrize("cut", [1, 2, 3, 4, 5])
def test_a_cut_in_the_middle_of_a_trace(journal, cut):
    """It is kept from its first line, as the same error with the same
    fingerprint, and the lines kept are counted with it."""
    lines = ["start", *TRACE, "ready", "fell"]
    journal(*(_line(line, "3") for line in lines))
    read = logs._capture_entries("u", 1000, len(lines) - cut)
    whole = ["\n".join(TRACE)] if cut < 5 else []
    assert _texts(read) == [*whole, "ready", "fell"]
    assert read[1] == (6 if cut < 5 else 2)


@pytest.mark.parametrize("asked", [1, 100])
@pytest.mark.parametrize("before", [201, 210, 300, 900])
def test_a_trace_that_begins_far_before_the_lines_asked(journal, before, asked):
    """Its last line, the error itself, is among those: it is there, with 200
    more at most of the trace."""
    frames = [TRACE[1]] * (before + asked - 2)
    lines = [TRACE[0], *frames, "ValueError: 12"]
    journal(*(_line(line, "3") for line in lines))
    read = logs._capture_entries("u", 1000, asked)
    assert _texts(read)[-1] == "ValueError: 12"
    assert read[1] == (1 if asked == 1 else asked + 200)


def test_a_trace_that_begins_before_what_is_read(journal, monkeypatch):
    monkeypatch.setattr(logs, "_LINES_BEFORE", 1)
    journal(*(_line(line, "3") for line in [*TRACE, "fell"]))
    read = logs._capture_entries("u", 1000, 2)
    assert _texts(read) == ["ValueError: 12", "fell"] and read[1] == 2


@pytest.mark.parametrize(
    "asked, lines",
    [(10**9, logs._MAX_CAPTURE_LINES)]
    + [(bad, logs._DEFAULT_LINES) for bad in ("garbage", None, 0, -5)],
)
def test_capture_entries_clamps_lines(journal, asked, lines):
    """What is held has a limit, whatever the backend asks for."""
    fake = journal(*["{}"] * 12000)
    logs._capture_entries("u", None, asked)
    assert fake.given == min(12000, lines + logs._LINES_BEFORE + 1)


def test_capture_entries_since(journal):
    fake = journal()
    for since, args in (
        (1700000000, ["--since", "@1700000000"]),
        ("2 hours ago", ["--since", "2 hours ago"]),
        (True, []),
        (None, []),
    ):
        assert logs._capture_entries("u", since, 100) == ([], None)
        assert fake.args == ["-r", "-u", "u", *args]


@pytest.mark.parametrize(
    "error, said",
    [
        (OutOfTime(), "journalctl capture timed out for 'u'"),
        (Unread("journalctl ended with 1"), "failed for 'u': journalctl ended with 1"),
        (RuntimeError("boom"), "failed for 'u': boom"),
    ],
)
def test_a_capture_that_fails_has_no_entries(journal, monkeypatch, error, said):
    """Whatever was read until then."""
    told = []
    monkeypatch.setattr(logs, "log", lambda text, level: told.append(text))
    journal(_line("one"), error=error)
    assert logs._capture_entries("u", None, 100) is None
    assert len(told) == 1 and told[0].endswith(said)


def test_a_capture_with_a_program(program):
    """Left once it gave enough."""
    program(
        '[ "$1 $2 $3 $4 $5 $6" = "--no-pager -q -o json -r -u" ] || exit 1; '
        'while :; do echo \'{"MESSAGE": "one"}\'; done'
    )
    entries, last_lines = logs._capture_entries("u", 1000, 10)
    assert len(entries) == last_lines == 10
    program("exec sleep 60")
    assert logs._capture_entries("u", 1000, 10, timeout=0.2) is None


# --- build_capture_bundle ---


def test_bundle_none_when_capture_fails():
    assert (
        build_capture_bundle(
            {"capture_id": "x", "unit": "u"}, _entries_fn=lambda *a: None
        )
        is None
    )


def test_bundle_empty_window_still_acks():
    bundle = build_capture_bundle(
        {"capture_id": "cap-1", "unit": "nginx.service", "since": 1000},
        _entries_fn=lambda *a: ([], None),
    )
    assert bundle["capture_id"] == "cap-1"
    assert bundle["posture"] == "digest"
    assert bundle["raw"] is None
    assert bundle["truncated"] is False
    assert bundle["digest"]["counts"] == {"error": 0, "warn": 0, "info": 0}
    assert bundle["redaction"] == {"version": 4, "applied": True, "best_effort": True}


def test_bundle_with_entries_builds_digest():
    entries = [{"priority": "3", "message": "kernel panic"}]
    bundle = build_capture_bundle(
        {"capture_id": "cap-2", "unit": "u"}, _entries_fn=lambda *a: (entries, None)
    )
    assert bundle["digest"]["counts"]["error"] == 1
    assert bundle["digest"]["fingerprints"][0]["severity"] == "error"
    assert bundle["truncated"] is False
    assert "last_lines" not in bundle["digest"]


# --- fingerprint memo (identical repeated lines) ---


def test_build_digest_fingerprints_identical_lines_once(monkeypatch):
    """Log storms repeat one raw line thousands of times; the per-call memo
    must run the ~15-regex fingerprint pass once per distinct raw line while
    keeping counts and grouping exact."""
    real_fp = logs.fingerprint
    calls = []

    def counting_fp(message):
        calls.append(message)
        return real_fp(message)

    monkeypatch.setattr(logs, "fingerprint", counting_fp)
    entries = [{"priority": "3", "message": "disk full on /dev/sda1"}] * 200 + [
        {"priority": "4", "message": "cache miss"}
    ]
    digest, truncated = build_digest(entries)
    assert truncated is False
    assert len(calls) == 2  # once per distinct raw line, not per entry
    assert digest["counts"] == {"error": 200, "warn": 1, "info": 0}
    storm = [f for f in digest["fingerprints"] if f["count"] == 200][0]
    assert storm["severity"] == "error"


def test_redact_catches_cephx_key_material():
    """cephx secrets are 38 base64 chars + '==' padding, written as
    `key = AQ...` in keyrings and quoted into ceph's own parse errors. Both
    the labeled shape and the bare-blob shape must redact."""
    from fivenines_agent.logs import redact

    key = "AQ" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8" + "=="
    labeled = f"    key = {key}"
    out = redact(labeled)
    assert key not in out
    assert "REDACTED" in out  # blob rule (position 2) or the key-labeled rule
    # Bare quoted shape ("failed to decode key '<KEY>'") via the blob rule.
    quoted = f"failed to decode key '{key}'"
    out = redact(quoted)
    assert key not in out


def test_redact_blob_rule_runs_before_email_rule():
    """The blob rule collapses long unbroken runs BEFORE the email regex sees
    them: the email pattern backtracks quadratically on long tokens, and
    redact() runs on the watchdog-bounded collection loop."""
    import time as time_module

    from fivenines_agent.logs import redact

    long_token = "A" * 200000
    start = time_module.process_time()
    out = redact(f"prefix {long_token} suffix")
    elapsed = time_module.process_time() - start
    assert "[REDACTED_BLOB]" in out
    assert elapsed < 2  # quadratic behavior measured in tens of seconds


@pytest.mark.parametrize(
    "text, value",
    [
        ('{"password":"Qm7wXk2z"}', "Qm7wXk2z"),
        ('{"password" : "Qm7 wXk2z", "n": 1}', "wXk2z"),
        ("{'token': 'Rv8 Tw5Xy'}", "Tw5Xy"),
        ('{"api_key" = "Hx7pQ2vL"}', "Hx7pQ2vL"),
        ('{"Secret":918273645}', "918273645"),
        # After a comma that ends a value.
        ('{"a": 1, "token": "Rv8 Tw5Xy"}', "Tw5Xy"),
        ('{"a": "b",\n  "pwd": "Rv8 Tw5Xy"}', "Tw5Xy"),
        ("{'a': None, 'secret': 'Rv8 Tw5Xy'}", "Tw5Xy"),
        ('{"a": true, "b": [1], "token": "Rv8 Tw5Xy"}', "Tw5Xy"),
        ('{"a": {}, "token": "Rv8 Tw5Xy"}', "Tw5Xy"),
        # An escaped closing quote before an encoded newline.
        ('{"msg": "{\\"Authorization\\":\\"Basic Tw5Xy\\"\\n}"}', "Tw5Xy"),
        (
            json.dumps({"m": json.dumps({"m": '{"Authorization":"Basic Tw5Xy"\n}'})}),
            "Tw5Xy",
        ),
        # Base64 padding and URLs are no assignments.
        ('{"Authorization":["Basic ZGVtbw== Tw5Xy"]}', "Tw5Xy"),
        ('{"token":"https://a.example:8443/x Tw5Xy"}', "Tw5Xy"),
        ('{"token":-12.5e3}', "12"),
        ('{"msg":"{\\"pwd\\":\\"Zq9 xVb7\\"}"}', "xVb7"),
        ('{"access_key":"Kp3\\"Vz9q"}', "Vz9q"),
        # JSON quoted twice: the key and the value behind three backslashes.
        (r'{"msg":"{\\\"pwd\\\":\\\"Zq9 xVb7\\\"}"}', "xVb7"),
    ],
)
def test_redact_masks_the_whole_value_of_a_quoted_key(text, value):
    """A quoted key (JSON, a Python dict) is a key too, and its quoted value
    goes whole: spaces and escaped quotes do not end it."""
    out = redact(text)
    assert value not in out
    assert "REDACTED" in out


def test_redact_keeps_the_label_and_what_follows_a_quoted_value():
    assert redact('{"password": "a b", "user": "alice"}') == (
        '{"password=[REDACTED], "user": "alice"}'
    )


@pytest.mark.parametrize(
    "text, expected",
    [
        (
            '{\\"password\\":\\"x y\\",\\"user\\":\\"bob\\"}',
            '{\\"password=[REDACTED],\\"user\\":\\"bob\\"}',
        ),
        # A literal backslash, then a literal quote, inside a value quoted
        # once: runs of 5 and 3 backslashes, not its closing run of 1.
        (
            r"{\"password\":\"a\\\\\",\"u\":1}",
            r"{\"password=[REDACTED],\"u\":1}",
        ),
        (
            r"{\"password\":\"a\\\"b c\",\"u\":1}",
            r"{\"password=[REDACTED],\"u\":1}",
        ),
        # Quoted twice: the value closes on its own run of 3 backslashes.
        (
            r'{"msg":"{\\\"pwd\\\":\\\"a b\\\",\\\"user\\\":\\\"bob\\\"}"}',
            r'{"msg":"{\\\"pwd=[REDACTED],\\\"user\\\":\\\"bob\\\"}"}',
        ),
    ],
)
def test_redact_closes_a_value_opened_with_an_escaped_quote_on_its_escaped_quote(
    text, expected
):
    """A value opened with a backslash-quote (JSON quoted inside a string)
    ends at the next backslash-quote: read as an escape, it ran on and took
    the members after it, a credential's label included."""
    assert redact(text) == expected


@pytest.mark.parametrize(
    "text, value",
    [
        # A quote that closes a string around the label opens no value: the
        # next credential keeps its own value masked.
        ('msg="missing password:" token="Hq4Tz8Wp"', "Hq4Tz8Wp"),
        # What is glued to a closing quote goes with the value: that quote
        # closed nothing.
        ("pwd\\t:'pwd='S7Qx msg", "S7Qx"),
        # A bare value does not take the next credential label either.
        ('password"=token: Vn3Kc7Rm', "Vn3Kc7Rm"),
        # The escaped tab of a nested JSON document stands between them.
        ('{"msg": "{\\"password\\":\\t\\"Pz6Lw2Dy\\"}"}', "Pz6Lw2Dy"),
        # A JSON document inside a Python repr: its escaped quote is `\\\\"`.
        (
            repr({"msg": json.dumps({"password": 'left"Jb5Xs9Qe'})}),
            "Jb5Xs9Qe",
        ),
    ],
)
def test_redact_keeps_masking_the_credential_after_a_quoted_or_escaped_value(
    text, value
):
    assert value not in redact(text)


@pytest.mark.parametrize(
    "template",
    [
        '{\\"token\\": \\"x\\", \\"error\\": \\"%s\\"}',
        r'{"m":"{\\\"token\\\":\\\"x\\\",\\\"error\\\":\\\"%s\\\"}"}',
    ],
)
def test_redact_keeps_apart_the_fingerprints_of_messages_differing_after_a_token(
    template,
):
    from fivenines_agent.logs import fingerprint

    assert fingerprint(template % "disk full") != fingerprint(
        template % "permission denied"
    )


@pytest.mark.parametrize(
    "text, expected",
    [
        # A quote followed by a blank, a separator or the end opens no value.
        ('msg="missing password:" error=EIO', 'msg="missing password:" error=EIO'),
        ('{"m": "bad token", "e": 1}', '{"m": "bad token", "e": 1}'),
        # A key inside a quoted value ends it, and is read with its own value.
        ('token="token:sample" error=expired', 'token=[REDACTED]" error=expired'),
        # `)` and `|` end a field too.
        (
            '    input("Password:")\nEOFError',
            '    input("Password=[REDACTED]\nEOFError',
        ),
        ('level=error|token="x"|error=EIO', 'level=error|token=[REDACTED]"|error=EIO'),
        # A quoted key ending with a label is no key: its opening quote is not
        # right before the label.
        ('{"unexpected token": "identifier"}', '{"unexpected token": "identifier"}'),
    ],
)
def test_redact_keeps_what_follows_a_value_it_does_not_take(text, expected):
    assert redact(text) == expected


@pytest.mark.parametrize(
    "text, other",
    [
        ('msg="missing password:" error=EIO', 'msg="missing password:" error=EBUSY'),
        ('input("Password:")\nEOFError', 'input("Password:")\nKeyboardInterrupt'),
        ('{"unexpected token": "identifier"}', '{"unexpected token": "operator"}'),
        ('Expected "token:". Got invalid signature', 'Expected "token:". Got timeout'),
        ('msg="expected token=" error=EIO', 'msg="expected token=" error=EBUSY'),
        # An escaped newline after the quote ends the string around the label.
        ('msg="expected token:"\\n error=EIO', 'msg="expected token:"\\n error=EBUSY'),
        # The bare value of a quoted key ends at `,`, `}` or `]`.
        ('{"token":null},error=EIO', '{"token":null},error=EBUSY'),
        ('"token":null|error=EIO', '"token":null|error=EBUSY'),
        ('Failed to parse "token": EIO', 'Failed to parse "token": EBUSY'),
        # A JSON number is read alone.
        (
            '{"msg":"\\"token\\":123\\nerror=EIO"}',
            '{"msg":"\\"token\\":123\\nerror=EBUSY"}',
        ),
        (
            'msg="missing password:"-> error=EIO',
            'msg="missing password:"-> error=EBUSY',
        ),
        (
            'msg="missing password:"\\x1b[0m error=EIO',
            'msg="missing password:"\\x1b[0m error=EBUSY',
        ),
        # A quoted key is a member of a structure, not a word in prose.
        (
            'Failed to parse "token": "bad escape"',
            'Failed to parse "token": "no comma"',
        ),
        # A quote that `+` follows closes a string in source code.
        (
            'raise ValueError("Password:"+ reason)\nEIO',
            'raise ValueError("Password:"+ reason)\nEBUSY',
        ),
        # A quoted key's value not closed on its line is read up to its first
        # blank or quote only.
        ('{"password":"my-token="} error=EIO', '{"password":"my-token="} error=EBUSY'),
        # A comma in prose does not make the quoted word after it a key.
        ('Syntax error, "token": "identifier"', 'Syntax error, "token": "operator"'),
        # A quote that a field's characters follow opens that field: it does
        # not close the value before it.
        (
            'request={"password":"my-token="} error=EIO path="/tmp"',
            'request={"password":"my-token="} error=EBUSY path="/tmp"',
        ),
        # Nor is one after another field's assignment, whatever follows it.
        (
            'request={"password":"my-token="} error=EIO password="!sample"',
            'request={"password":"my-token="} error=EBUSY password="!sample"',
        ),
        # An encoded line end ends a quoted key's value.
        (
            json.dumps({"msg": "{'token':'cut\n EIO reading users' files"}),
            json.dumps({"msg": "{'token':'cut\n EBUSY reading users' files"}),
        ),
        # A quoted key's escaped value ends at the other quote too.
        (
            "{'msg':'{\\\"token\\\":\\\"cut','error':'EIO','detail':'users\\\" files'}",
            "{'msg':'{\\\"token\\\":\\\"cut','error':'EBUSY','detail':'users\\\" files'}",
        ),
        # Nor is a field's opening quote that a backslash follows.
        (
            'request={"password":"my-token="} error=EIO path="\\\\server\\share"',
            'request={"password":"my-token="} error=EBUSY path="\\\\server\\share"',
        ),
        # An empty field after a value is no closing quote of it.
        (
            'request={"password":"my-token="} error=EIO path=""',
            'request={"password":"my-token="} error=EBUSY path=""',
        ),
        # A quoted key's value cut inside a string in the other quote.
        (
            '{"request": "{\'token\':\'cut", "error": "EIO", "detail": "users\' files"}',
            '{"request": "{\'token\':\'cut", "error": "EBUSY", "detail": "users\' files"}',
        ),
    ],
)
def test_redact_keeps_apart_the_fingerprints_of_errors_after_a_label(text, other):
    from fivenines_agent.logs import fingerprint

    assert fingerprint(text) != fingerprint(other)


def test_redact_gives_a_long_token_the_fingerprint_of_a_short_one():
    """A token long enough for the long-blob rule is a marker by the time the
    quoted rule reads it: both read `token=[REDACTED]`."""
    short = redact('login {"token":"abc"} rejected')
    assert short == redact('login {"token":"' + "x" * 40 + '"} rejected')
    assert short == 'login {"token=[REDACTED]} rejected'


@pytest.mark.parametrize(
    "text, masked",
    [
        # A value that does not close on its line (cut, or a backslash before
        # a newline) ends at its first blank or quote.
        ('{"authorization":"Wq4 zRt8', '{"authorization=[REDACTED] zRt8'),
        ('{"passwd":"Ab1 Cd2\\', '{"passwd=[REDACTED] Cd2\\'),
        ('{"token": "Ab1 Cd2\\\nmore"}', '{"token=[REDACTED] Cd2\\\nmore"}'),
        # A quoted key is a member of a structure when a blank, not an encoded
        # newline, stands between it and its bracket.
        (
            '{"msg":"{\\n  \\"password\\": \\"sample\\"\\n}"}',
            '{"msg":"{\\n  \\"password\\": \\"sample\\"\\n}"}',
        ),
    ],
)
def test_redact_knows_where_a_quoted_member_starts_and_ends(text, masked):
    assert redact(text) == masked


def test_redact_reads_escaped_values_of_three_depths_in_linear_time():
    """Values behind escaped quotes that never close, ever deeper: with any
    depth allowed, each read rescanned the text after it (2.8 s for 141 KB).
    Only runs of 1, 3 and 7 backslashes open such a value."""
    import time as time_module

    text = "".join(
        '{\\"token\\":' + "\\" * (2 * depth + 1) + '"a b ' for depth in range(400)
    )
    start = time_module.process_time()
    redact(text)
    assert time_module.process_time() - start < 2
    # A run of 5 opens nothing: read as before.
    text = r'{"msg":"{\"token\":\\\\\"Kw5 Rp8\\\\\"}"}'
    assert redact(text) == text


def test_redact_reads_a_list_of_quoted_labels_in_linear_time():
    """Quoted labels with no assignment after them (a JSON list of field
    names) do not run the lookbehinds of a quoted key's context."""
    short, long = (
        json.dumps({"fields": ["pwd", "token"] * count}) for count in (10000, 40000)
    )
    assert redact(long) == long
    assert growth(redact, short, long) < LIMIT


@pytest.mark.parametrize(
    "text",
    [
        '{"password":"' + "a b " * 65536 + '"}',
        '{"password":' + " " * 262144 + '"x"}',
        '{"m":"{\\"password\\":\\"' + "a b " * 65536 + '\\"}"}',
    ],
    # Short ids: pytest puts the id in PYTEST_CURRENT_TEST, which Windows
    # caps at 32767 characters.
    ids=lambda text: text[:30],
)
def test_redact_reads_a_long_quoted_value_in_bounded_memory(text):
    """A loop over alternatives saved a backtracking state per character it
    read: 92 MiB for a 512 KiB quoted value. The loops are unrolled."""
    import tracemalloc

    tracemalloc.start()
    try:
        out = redact(text)
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert "a b a" not in out
    assert peak < 4 * len(text) + 2**20


def test_redact_masks_the_first_word_of_a_quoted_value_not_closed():
    assert redact('{"authorization":"Wq4 zRt8') == '{"authorization=[REDACTED] zRt8'
    assert redact('{"pwd":"a b\\\nc"}') == '{"pwd=[REDACTED] b\\\nc"}'


@pytest.mark.parametrize(
    "text, values",
    [
        # Values the previous rules masked, next to quoted values: each row
        # is a text an earlier version of this change showed a value of.
        # Around a cephx key.
        ('"secret\\"=,key: AQBzZXRlY3JldGtleWV4YW1w', ["AQBzZXRlY3JldGtleWV4YW1w"]),
        ('"token":123/key= AQBzZXRlY3JldGtleWV4YW1w', ["AQBzZXRl"]),
        # Around an email.
        ('{"token": 7@a.example.org}', ["example"]),
        # Quoted values the change masks whole.
        ('{"api-key":"abcdefghijklmnopqrst extra words"}', ["extra", "words"]),
        ('{"password":"abc token=one two three"}', ["one"]),
        ('{"password":"prefix token=\'inner\' suffix"}', ["inner"]),
        ('{"Authorization":["Basic ZGVtbw=="]}', ["ZGVtbw"]),
        ('{"password":" sample value"}', ["sample", "value"]),
        ('{"password":", sample value"}', ["sample", "value"]),
    ],
)
def test_redact_masks_every_value_main_masked(text, values):
    out = redact(text)
    for value in values:
        assert value not in out


@pytest.mark.parametrize(
    "text",
    [
        '{"secret_name": "visible"}',
        '{"tokens": 3, "keyword": "x"}',
        "connection refused on socket",
        "unit 'nginx.service' entered failed state",
    ],
)
def test_redact_leaves_other_quoted_keys_alone(text):
    assert redact(text) == text


@pytest.mark.parametrize(
    "text",  # its start, what it repeats, how many times, its end
    [
        ("", 'token="', 40000, ""),
        ("", 'token=\\"', 15000, ""),
        ("", '"password":', 10000, '"x'),
        ("", "password='", 15000, "\\"),
        ("", '"token"', 20000, ""),
        ("", 'key"', 30000, ""),
        ("pwd", "\\", 100000, ""),
        ("", "token=" + "\\" * 30 + '"a ', 3000, ""),
        ("", "key" + "\\" * 50 + ": " + "\\" * 50 + "x ", 2000, ""),
        ("token=", '\\\\"', 30000, ""),
        ('pwd=\\"', "\\", 200000, ""),
        ('pwd=\\\\\\"', "a\\\\\\\\", 40000, ""),
        ("", 'token=\\"' + "\\" * 40 + '" ', 3000, ""),
        ('token=\\\\\\"', "\\" * 7 + "x", 30000, ""),
        ("pwd=", "token=", 30000, ""),
        ('token="', "token ", 30000, ""),
        ('password="', "token" + " " * 50, 3000, ""),
        ("", "pwd" + "\\t" * 500 + " ", 300, ""),
        ("", "pwd='a'", 40000, ""),
        ("", 'token:"' + "x" * 50 + '"y', 3000, ""),
        ('p="', '\\"', 100000, ""),
        ('"', "password", 30000, ""),
        ("", '"token' + "\\" * 30 + "'x ", 3000, ""),
    ],
    # Short ids: pytest puts the id in PYTEST_CURRENT_TEST, which Windows
    # caps at 32767 characters.
    ids=lambda text: (text[0] + text[1] * 30)[:30],
)
def test_redact_stays_linear_on_quoted_keys(text):
    """A quoted value is read up to its closing quote or the text's end and
    never fails once opened, so no input makes the rule rescan: redact()
    runs on the watchdog-bounded collection loop."""
    start, repeated, count, end = text
    short, long = (start + repeated * n + end for n in (count // 4, count))
    assert growth(redact, short, long) < LIMIT


@pytest.mark.parametrize("end", ["", '"'], ids=["open", "quote"])
@pytest.mark.parametrize(
    "name",
    [
        "x_pass",
        "DB_PASS",
        "PGPASSWORD",
        "passphrase",
        "pwd",
        "token",
        '{"x_pass',
        '{"DB_PASS"',
        '{"PGPASSWORD',
        '{"pwd',
        '{"token"',
    ],
)
def test_redact_reads_a_long_run_of_backslashes_in_linear_time(name, end):
    """What a name costs follows the length of the run of backslashes after
    it, whether a quote ends the run or not."""
    short, long = (name + "\\" * n + end for n in (1000, 4000))
    assert growth(redact, short, long) < LIMIT


def _previous_redact(text):
    """redact() as it was before quoted keys were read: every rule but the
    quoted one, which is the last and the only one added."""
    rules = logs._REDACTIONS[:-1]
    assert logs._REDACTIONS[-1][0].pattern.startswith(r"(?i)(?<=[{,\s\\][\"'])(?=(")
    for pattern, replacement in rules:
        text = pattern.sub(replacement, text)
    return text


def test_redact_never_shows_a_word_the_previous_rules_masked():
    """Seeded differential test: random texts of labels (bare and quoted, in
    random case), quotes, backslash runs, separators and marker words; every
    word the previous rules masked stays masked (a label may stay, as the
    label of its own masked value)."""
    import random

    rng = random.Random(11)
    labels = ["password", "token", "pwd", "secret", "api_key", "api-key", "key"]
    quotes = ['"', "'", '\\"', '\\\\\\"']
    frags = [
        "=",
        ":",
        ": ",
        '"',
        "'",
        "\\",
        "\\\\",
        "\\\\\\",
        " ",
        ",",
        "{",
        "}",
        "\n",
        "x",
        "msg",
        "\\t",
        "\\n",
        ")",
        "|",
        "(",
        "[",
        "]",
        ";",
        ".",
        "-",
        "[REDACTED]",
        "/",
        "/a/b/c/",
        "+",
        "@a.example.org",
        "7",
    ]

    def spell(word):
        return "".join(c.upper() if rng.random() < 0.5 else c for c in word)

    for _ in range(20000):
        parts = []
        for k in range(rng.randint(3, 22)):
            r = rng.random()
            if r < 0.2:
                parts.append("S%dQ" % k)
            elif r < 0.23:
                parts.append("AQ%dBzZXRlY3JldGtleWV4" % k)
            elif r < 0.42:
                parts.append(spell(rng.choice(labels)))
            elif r < 0.48:
                parts.append(
                    rng.choice(quotes) + spell(rng.choice(labels)) + rng.choice(quotes)
                )
            else:
                parts.append(rng.choice(frags))
        text = "".join(parts)
        before, after = _previous_redact(text), redact(text)
        for word in re.findall(
            r"S\d+Q|AQ\d+BzZXRlY3JldGtleWV4|[A-Za-z]+-?[A-Za-z_]*", text
        ):
            if text.count(word) != 1 or word in before or word.lower() in ("x", "msg"):
                continue
            assert word not in after.replace(word + "=[REDACTED]", ""), text


_PW = "Qm7" + "wXk2z"


@pytest.mark.parametrize(
    "text",
    [
        # The long-run rule took `//` and the user before the connection
        # string rule could read them.
        "postgres://" + "u" * 36 + ":" + _PW + "@db",
        "x" * 200 + " postgres://" + "u" * 40 + ":" + _PW + "@db:5432/app",
        "x" * 40 + "postgres://u:" + _PW + "@db",
        "redis://:" + _PW + "@cache:6379",
        # ... a label glued to a path, with its `=`.
        "config/production/database/main/password=" + _PW,
        "a" * 40 + "/token: " + _PW,
        # ... a token's first 38 characters.
        "Authorization: Bearer " + "a" * 40 + "-" + _PW,
        "Authorization: Bearer abc+" + _PW + "/x==",
        "Authorization: Bearer Bearer sk_" + _PW,
        "Bearer +Bearer " + _PW,
        # ... a password holding a `/` inside a long run.
        "postgres://user:" + "a" * 20 + "/" + "b" * 20 + "_" + _PW + "@db",
        # ... the header of a JWT carrying a kid.
        "jwt eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6ImFiYzEyMyJ9"
        ".eyJzdWIiOiIxMjM0In0.Sfl" + _PW + "_MeJf36POk6yJV-adQssw5c",
    ],
    ids=lambda text: text[-24:],
)
def test_redact_masks_a_secret_the_long_run_rule_would_reach_first(text):
    out = redact(text)
    assert _PW not in out
    assert "REDACTED" in out
    assert logs.redact_tracked(text)[0] == out


@pytest.mark.parametrize(
    "text",
    [
        "a." * 50000 + "@",
        "a_" * 50000,
        "a%" * 50000,
        "-eyJ" * 25000,
        "eyJ" + "a." * 50000,
        "-eyJ" * 25000 + ".a",
        "-eyJ" * 12500 + "." + "a-eyJ" * 10000 + ".",
        "x://u:" + "p:" * 50000,
        "a-" * 50000 + "password",
        '{"x_token":' * 9000,
        "x://u:" + "a@" * 50000,
        "basic " * 16000,
        "Basic " + "A" * 100000 + "!",
        "a://" * 25000,
        "bearer +" * 12500,
    ],
    ids=lambda text: text[:8],
)
def test_redact_reads_100k_of_any_run_in_linear_time(text):
    """Runs the long-run rule does not collapse (a dot, an underscore, a
    percent sign or a dash breaks it): each rule starts only where its run
    starts. The email and JWT rules took 6 to 8 s on each of these."""
    import time as time_module

    start = time_module.process_time()
    redact(text)
    assert time_module.process_time() - start < 2


@pytest.mark.parametrize(
    "text, shown",
    [
        ("abceyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abc-DEF_123", "abc[REDACTED_JWT]"),
        (
            "id_token_eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abc-DEF_123",
            "id_token_[REDACTED_JWT]",
        ),
        ("x eyJ.eyJa.b.c", "x eyJ.[REDACTED_JWT]"),
        ("a-eyJ.b eyJa.b", "a-eyJ.b eyJa.b"),
    ],
)
def test_redact_masks_a_jwt_glued_to_what_precedes_it(text, shown):
    assert redact(text) == shown
    assert logs.redact_tracked(text)[0] == shown


_BASIC = base64.b64encode(("alice:" + _PW).encode()).decode()


@pytest.mark.parametrize(
    "text, secret",
    [
        ("Authorization: Basic " + _BASIC, _BASIC),
        ("Proxy-Authorization: Basic " + _BASIC, _BASIC),
        ("Proxy-Authorization: NTLM TlRMTVNTUAAB" + _PW, _PW),
        ("upstream sent Basic " + _BASIC + " for alice", _BASIC),
        ("access_token=" + _PW, _PW),
        ("refresh_token: " + _PW, _PW),
        ("client_secret=" + _PW, _PW),
        ("x-api-key: " + _PW, _PW),
        ("AWS_SECRET_ACCESS_KEY=" + _PW, _PW),
        ("MYSQL_ROOT_PASSWORD=" + _PW, _PW),
        ("db.password=" + _PW, _PW),
        ("secret_key=" + _PW, _PW),
        ('{"access_token":"' + _PW + '","token_type":"bearer"}', _PW),
        ("{'client_secret': '" + _PW + "'}", _PW),
        ('{"msg":"{\\"refresh_token\\":\\"' + _PW + '\\"}"}', _PW),
        # A connection string's password holding a raw `@`: the last `@`
        # before the host ends it.
        ("postgres://u:" + "p" + "@" + _PW + "@db:5432/app", _PW),
        ("postgres://u:" + _PW + "@x@db", _PW),
        # A label after the scheme is the generic rule's (logfmt).
        ("method=GET authorization=basic password=" + _PW + " user=bob", _PW),
        ("Authorization: Negotiate token=" + _PW, _PW),
        ("Authorization: Bearer password=" + _PW, _PW),
        ("Authorization: Bearer " + _PW + "-token=", _PW),
        ("Authorization: Bearer " + _PW + '_pwd="', _PW),
        ("authorization=basic key=AQBdUIBdAAAAABAA9kq8f2" + _PW, _PW),
        ("Authorization: Bearer " + _PW + "-key=x7Yz", _PW),
        ("Authorization: Bearer key" + _PW, _PW),
        # A doubled scheme word is no token.
        ("auth=basic Basic " + _BASIC, _BASIC),
        ("Authorization: Basic Basic " + _BASIC, _BASIC),
    ],
    ids=lambda value: value[:24],
)
def test_redact_masks_basic_credentials_prefixed_labels_and_a_raw_at(text, secret):
    out = redact(text)
    assert secret not in out
    assert "REDACTED" in out
    assert logs.redact_tracked(text)[0] == out


@pytest.mark.parametrize(
    "text",
    [
        "basic auth failed for alice",
        "Basic Authentication required",
        "basic realm=x",
        "Basic " + base64.b64encode(b"no colon here").decode(),
        "Basic " + base64.b64encode(b"a:\x01b").decode(),
        "Basic " + base64.b64encode(b"\xff:\xfe").decode(),
        "Plan: Basic Only",
        "status: basic Ok",
        "Basic " + base64.b64encode(b"alice:").decode(),
        "token_type=bearer",
        "max_tokens=100",
        "sort_key=name",
        "https://host:8080/users/@me",
        '["access_token", "refresh_token"]',
    ],
)
def test_redact_leaves_words_that_are_no_credentials(text):
    assert redact(text) == text
    assert logs.redact_tracked(text) == (text, set())


@pytest.mark.parametrize(
    "text, shown",
    [
        ('password="two words" user=bob', 'password=[REDACTED]" user=bob'),
        ("password: 'two words', x", "password=[REDACTED]', x"),
        ('db.password = "two words"', 'db.password=[REDACTED]"'),
        # One word: the closing quote stays, as with several.
        ('password="word" user=bob', 'password=[REDACTED]" user=bob'),
        ('password="a \\" b c" x', 'password=[REDACTED]" x'),
        ("password='can\\'t hide' x", "password=[REDACTED]' x"),
        ("password=\"can't say 'hi' now\" x", 'password=[REDACTED]" x'),
        ('password="ab cd=" x', 'password=[REDACTED]" x'),
        ('password="\\"two words\\"" x', 'password=[REDACTED]" x'),
        ('password="\\\\srv two" x', 'password=[REDACTED]" x'),
        ("password=\"ab x='a' cd\" y", "password=[REDACTED] x='a' cd\" y"),
        ('password="ab user=x cd: y" x', 'password=[REDACTED]" x'),
        # JSON quoted inside a string, once and twice.
        (
            '{"msg":"password=\\"!two words\\" failed"}',
            '{"msg":"password=[REDACTED]\\" failed"}',
        ),
        (
            'password=\\"ab user=x cd\\" failed',
            'password=[REDACTED]\\" failed',
        ),
        (
            r"password=\\\"two words\\\" failed",
            r"password=[REDACTED]\\\" failed",
        ),
        # Not closed on its line: up to the line's end or a later field.
        ('password="cut words here', "password=[REDACTED]"),
        ('password="cut words\nnext line', "password=[REDACTED]\nnext line"),
        (
            'password="cut words error=EIO path="/tmp"',
            'password=[REDACTED] error=EIO path="/tmp"',
        ),
        # An escaped quote first, with no word after it.
        ('password="\\"!two words\\"" x', 'password=[REDACTED]" x'),
        (
            'password=\\"cut words error=EIO path=\\"/tmp',
            'password=[REDACTED] error=EIO path=\\"/tmp',
        ),
    ],
)
def test_redact_masks_the_whole_quoted_value_of_a_bare_key(text, shown):
    assert redact(text) == shown
    assert logs.redact_tracked(text)[0] == shown


@pytest.mark.parametrize(
    "text",
    [
        'msg="missing password:" error=EIO',
        'input("Password:")',
        'Expected "token:". Got invalid signature',
        'password: "" is not allowed',
        "password='",
    ],
)
def test_redact_takes_no_closing_quote_for_a_value(text):
    assert logs._values(logs._QUOTED_VALUE, text) == []


@pytest.mark.parametrize(
    "text, shown",
    [
        (
            '{:password=>"abc", :user=>"bob"}',
            '{:password=[REDACTED]", :user=>"bob"}',
        ),
        ('{"password"=>"two words"}', '{"password"=>[REDACTED]"}'),
        ("['password' => 'x y', 'u' => 1]", "['password' =>[REDACTED]', 'u' => 1]"),
        ("array('token' => \"x\")", "array('token' =>[REDACTED]\")"),
        ("'token' => ['a b', 1]", "'token' =>[REDACTED]', 1]"),
        ('{\\"token\\"=>\\"a b\\"}', '{\\"token\\"=>[REDACTED]\\"}'),
        ("password => abc user", "password=[REDACTED] user"),
        ("token := abc user", "token=[REDACTED] user"),
        ("authorization => Basic abc x", "authorization=[REDACTED] x"),
        ("'password' => NULL, 'u' => 1", "'password' => NULL, 'u' => 1"),
        ("'password' => '', 'u' => 1", "'password' => '', 'u' => 1"),
        # More labels.
        ("PGPASSWORD=abc psql -h db", "PGPASSWORD=[REDACTED] psql -h db"),
        ("PGPASSWORD='two words' psql", "PGPASSWORD=[REDACTED]' psql"),
        ("REDISCLI_AUTH=abc redis-cli", "REDISCLI_AUTH=[REDACTED] redis-cli"),
        ("passphrase=abc x", "passphrase=[REDACTED] x"),
        ("passphrase => abc x", "passphrase =>[REDACTED] x"),
        ('passphrase: "two words" x', 'passphrase:[REDACTED]" x'),
        # Bare after `passphrase:`, only a word alone on its line, or up to
        # what closes it.
        ("passphrase: abc", "passphrase:[REDACTED]"),
        ("ssh_passphrase: abc \nx", "ssh_passphrase:[REDACTED] \nx"),
        ("{passphrase: abc, user: x}", "{passphrase:[REDACTED] user: x}"),
        ("{passphrase: abc,user: x}", "{passphrase:[REDACTED] x}"),
        ("{passphrase: abc }", "{passphrase:[REDACTED] }"),
        ('"passphrase: abc" x', '"passphrase:[REDACTED]" x'),
        ("passphrase: abc; x", "passphrase:[REDACTED] x"),
        ("passphrase: token=>x y", "passphrase: token=[REDACTED] y"),
        ("passphrase: db_pass=x y", "passphrase: db_pass=[REDACTED] y"),
        ("MY_DB_PASS=a\\b x", "MY_DB_PASS=[REDACTED] x"),
        ("ssh-pass: abc", "ssh-pass:[REDACTED]"),
        ('{"SMTP_PASS": "x y", "u": 1}', '{"SMTP_PASS":[REDACTED], "u": 1}'),
        ('{"SMTP_PASS": ["x y"], "u": 1}', '{"SMTP_PASS":[REDACTED]], "u": 1}'),
        ('{"SMTP_PASS": null}', '{"SMTP_PASS": null}'),
        ('"DB_PASS" => "x y"', '"DB_PASS" =>[REDACTED]"'),
        # What follows is read by its own rule too.
        ("token => password: abc", "token=[REDACTED]=[REDACTED]"),
        ("passphrase: token: abc", "passphrase: token=[REDACTED]"),
        (
            'token => {"password":"x y"}',
            'token=[REDACTED]"password=[REDACTED]}',
        ),
        # A scheme alone on its line is the value.
        ("DB_PASS=Basic\nUSER=x", "DB_PASS=[REDACTED]\nUSER=x"),
        ("DB_PASS=Basic abc\nUSER=x", "DB_PASS=[REDACTED]\nUSER=x"),
        # A value that holds another assignment, or only its label.
        ('{:token=>{:password=>"two words"}}', '{:token=[REDACTED]"}}'),
        (
            '{:token=>{:password => "two words"}}',
            '{:token=[REDACTED] =>[REDACTED]"}}',
        ),
        ("token=>x=>token=>Basic abc y", "token=[REDACTED] y"),
        ("token=>token=>bob y", "token=[REDACTED] y"),
        ("token=>token=>x y", "token=[REDACTED] y"),
        (
            '{"DB_PASS":"{\\"token" : "abc"}',
            '{"DB_PASS":[REDACTED]=[REDACTED]}',
        ),
        # A nil or a null is no value only when it is the whole of it.
        ("PGPASSWORD=null.test psql", "PGPASSWORD=[REDACTED] psql"),
        ("DB_PASS=nil!more host=x", "DB_PASS=[REDACTED] host=x"),
        ("DB_PASS=nullable host=x", "DB_PASS=[REDACTED] host=x"),
        ("PGPASSWORD=null psql", "PGPASSWORD=null psql"),
        ("{:db_pass=>nil}", "{:db_pass=>nil}"),
        ("{:db_pass=>nil,:user=>1}", "{:db_pass=>nil,:user=>1}"),
        ("[{:db_pass=>nil}, {:user=>1}]", "[{:db_pass=>nil}, {:user=>1}]"),
        # A quote with no word after its punctuation closes a message.
        ('{"msg":"Enter passphrase:"}', '{"msg":"Enter passphrase:"}'),
        ('{"msg":"passphrase:","n":1}', '{"msg":"passphrase:","n":1}'),
        ('DB_PASS=")x7" y', 'DB_PASS=[REDACTED]" y'),
        # No counter.
        ("DB_PASS=1234 x", "DB_PASS=[REDACTED] x"),
        ("DB_PASS=12", "DB_PASS=[REDACTED]"),
        # Nor a score.
        ("DB_PASS=-0.001x", "DB_PASS=[REDACTED]"),
        ("DB_PASS=1.2.3", "DB_PASS=[REDACTED]"),
        ("db_pass=12345 x", "db_pass=[REDACTED] x"),
        ("db_pass=1234abc x", "db_pass=[REDACTED] x"),
        ('{"db_pass":"1234"}', '{"db_pass":[REDACTED]}'),
        ('{"db_pass":12345}', '{"db_pass":[REDACTED]}'),
        ('db_pass="1234" x', 'db_pass=[REDACTED]" x'),
    ],
)
def test_redact_reads_arrows_and_more_labels(text, shown):
    assert redact(text) == shown
    assert logs.redact_tracked(text)[0] == shown


@pytest.mark.parametrize(
    "text",
    [
        # A prompt, and the message after it.
        "gpg: error getting passphrase: Inappropriate ioctl for device",
        "Enter passphrase: ",
        "Enter passphrase:\nPermission denied",
        "Enter passphrase:\nabort",
        "Enter passphrase:\\nPermission denied",
        # An empty value ends with its line.
        "DB_PASS=\nFOO=bar",
        "DB_PASS: \r\nFOO=bar",
        # Counters.
        "spf_pass=1 dkim_pass=1",
        "spf_pass=true dkim_pass=False",
        "test_pass=18 test_fail=0",
        "ci.checks_pass=3,cases_pass: 4",
        "cases-pass => 1234",
        '{"tests_pass":42,"tests_fail":3}',
        '{\\"tests_pass\\": 42}',
        # Scores.
        "tests=[BAYES_00=-1.9,SPF_HELO_PASS=-0.001,SPF_PASS=-0.001] autolearn=ham",
        "tests=[BAYES_00=-1.9, SPF_HELO_PASS=-0.001, SPF_PASS=-0.001] autolearn=ham",
        "SPF_PASS=-0.0",
        "SPF_PASS=-0.0\nFOO=bar",
        "SPF_PASS=1.25 x",
        "SPF_PASS=-1 x",
        # An image and a volume.
        "Pulled reg.example/first-pass:v1.2.3",
        "docker run -v db_pass:/data reg.example/x",
    ],
)
def test_redact_keeps_prompts_empty_values_counters_and_scores(text):
    assert redact(text) == text


@pytest.mark.parametrize(
    "name", ["proxy", "fastcgi", "uwsgi", "scgi", "grpc", "memcached"]
)
def test_redact_keeps_the_address_of_an_nginx_directive(name):
    """`proxy_pass` names an address; a password in it is the connection
    string's. The variable PROXY_PASS, or `http_proxy_pass`, holds a secret."""
    for text in (
        '{"%s_pass": "http://backend:8080"}',
        "%s_pass=http://backend:8080",
        "nginx.%s_pass: http://backend:8080",
        '"%s_pass" => "http://backend:8080"',
        "%s_pass http://backend:8080;",
    ):
        assert redact(text % name) == text % name
    url = "http://app:" + "%s@backend:8080"
    for text in ("%s_pass=" % name + url, '{"%s_pass": "' % name + url + '"}'):
        assert redact(text % "two=words") == text % "[REDACTED]"
    for label in (name.upper() + "_PASS", name + "_PASS", "http_" + name + "_pass"):
        assert redact(label + "=abc x") == label + "=[REDACTED] x"


def test_the_rules_read_the_credential_labels_alone():
    """What the rules mask, redact() masks whatever _hidden_spans reads; a
    label added to a rule would change what that rule, or a later one, reads."""
    for pattern, _ in logs._REDACTIONS:
        assert "passphrase" not in pattern.pattern
        assert "=>" not in pattern.pattern


_URL = "postgres://app:%s@db:5432/x "


@pytest.mark.parametrize(
    "text, shown",
    [
        (
            _URL % "hunter2" + 'invalid port "hunter2"',
            _URL % "[REDACTED]" + 'invalid port "[REDACTED]"',
        ),
        # Percent-decoded, and percent-encoded in both ways.
        (_URL % "p%40s+s" + "got p@s+s", _URL % "[REDACTED]" + "got [REDACTED]"),
        (
            _URL % "p$s%40" + "a p%24s%40 b p$s%40",
            _URL % "[REDACTED]" + "a [REDACTED] b [REDACTED]",
        ),
        # Alone, and inside a longer word.
        (
            _URL % "hunter2" + "app_hunter2 hunter2x xhunter2 %3Ahunter2%40",
            _URL % "[REDACTED]" + "app_[REDACTED] hunter2x xhunter2 %3A[REDACTED]%40",
        ),
        (
            _URL % "hunter2x" + "ahunter2x hunter2x%0A hunter2xyz",
            _URL % "[REDACTED]" + "a[REDACTED] [REDACTED]%0A [REDACTED]yz",
        ),
        ("x://u:aba@h ababa aba", "x://u:[REDACTED]@h ababa [REDACTED]"),
        # A raw `@`: read up to the first one too.
        ("x://u:pw1@h1,u:pw2@h2 pw1", "x://u:[REDACTED]@h2 [REDACTED]"),
        # Words that stay.
        (_URL % "ab" + "ab app", _URL % "[REDACTED]" + "ab app"),
        (_URL % "[REDACTED]" + "[REDACTED] x", _URL % "[REDACTED]" + "[REDACTED] x"),
        # The scheme and the host stay, also when they are the same word.
        (
            "postgres://postgres:postgres@postgres/postgres",
            "postgres://[REDACTED]:[REDACTED]@postgres/[REDACTED]",
        ),
        # On another line of the same text.
        ("x://u:hunter2@h\nbad hunter2", "x://u:[REDACTED]@h\nbad [REDACTED]"),
        # As the URL writes it, whatever the case of its escapes.
        (
            _URL % "my%3apass" + "got my:pass my%3apass my%3Apass",
            _URL % "[REDACTED]" + "got [REDACTED] [REDACTED] [REDACTED]",
        ),
        (
            _URL % "p%C3%A9ss" + "got p\u00e9ss p%C3%A9ss \ud800",
            _URL % "[REDACTED]" + "got [REDACTED] [REDACTED] \ud800",
        ),
        # Each host of a list stays.
        (
            "x://u:" + "replica@db1:5432,replica:5433,[::1]/x,replica replica",
            "x://u:[REDACTED]@db1:5432,replica:5433,[::1]/x,[REDACTED] [REDACTED]",
        ),
        # An IPv6 host stays whole, its zone too.
        (
            "x://u:" + "2001@[2001:db8::1] fail 2001",
            "x://u:[REDACTED]@[2001:db8::1] fail [REDACTED]",
        ),
        (
            "x://u:" + "eth0@[fe80::1%25eth0]:5432/x fail eth0",
            "x://u:[REDACTED]@[fe80::1%25eth0]:5432/x fail [REDACTED]",
        ),
    ],
)
def test_redact_masks_a_connection_strings_password_everywhere(text, shown):
    assert redact(text) == shown
    assert logs.redact_tracked(text)[0] == shown


def _urls(count):
    return " ".join("x://u:Pw%05d@h" % index for index in range(count))


def test_redact_masks_the_whole_text_past_its_limits_of_passwords():
    limit = logs._MAX_URL_PASSWORDS
    text = _urls(limit) + " bad Pw00003\nport"
    assert redact(text).endswith(" bad [REDACTED]\nport")
    # The same ones again are no more passwords.
    assert redact(text + " " + _urls(limit)).count("x://u:[REDACTED]@h") == 2 * limit
    text = _urls(limit + 1) + " bad\nport"
    assert redact(text) == "[REDACTED]"
    assert logs.redact_tracked(text) == ("[REDACTED]", set(range(len(text))))

    places = logs._MAX_PASSWORD_PLACES
    text = "x://u:hunter2@h" + " hunter2" * (places - 1)
    assert redact(text).startswith("x://u:[REDACTED]@h [REDACTED]")
    assert redact(text + " hunter2") == "[REDACTED]"


# Built from parts: no literal here has the whole shape of a token.
_A = "aB3dE5gH7j"
_TOKENS = [
    ("gh" + "p_", _A * 3, 30),
    ("gh" + "s_", _A * 3, 30),
    ("github" + "_pat_", _A * 3, 30),
    ("gl" + "pat-", _A * 2, 20),
    ("gl" + "agent-", _A * 5, 50),
    ("dckr" + "_pat_", _A * 2, 20),
    ("xox" + "b-", "1234567890-" + _A * 2, 31),
    ("xox" + "p-", "123456-234567-345678-0123456789", 31),
    ("xapp" + "-", "1-A0B1C2D3-1234567890-" + _A * 2, 42),
    ("npm" + "_", _A * 3, 30),
    ("pypi" + "-AgE", _A * 3, 30),
    ("sk" + "_live_", _A + "k1L2m3", 16),
    ("rk" + "_test_", _A + "k1L2m3", 16),
    ("whsec" + "_", _A * 2, 20),
    ("sk" + "-ant-", _A * 3, 30),
    ("sk" + "-proj-", _A * 3, 30),
    ("hf" + "_", _A * 3, 30),
    ("hv" + "s.", _A * 2, 20),
    ("do" + "p_v1_", "0123456789abcdef" * 4, 40),
    ("shp" + "at_", "0123456789abcdef" * 2, 32),
    ("gl" + "sa_", _A * 3 + "k1", 32),
    ("AI" + "za", _A * 3 + "k1L2m", 35),
    ("ya" + "29.", _A * 2, 20),
    ("AK" + "IA", "ABCDEFGH23456789"[:16], 16),
    ("AS" + "IA", "ABCDEFGH23456789"[:16], 16),
    ("SG" + "." + _A + "k1L2m3" + ".", _A + "k1L2m3", 16),
]


def _by_the_rules(text):
    """The text _REDACTIONS alone leave."""
    for pattern, replacement in logs._REDACTIONS:
        text = pattern.sub(replacement, text)
    return text


@pytest.mark.parametrize("prefix, rest, shortest", _TOKENS)
def test_redact_masks_a_known_token_without_a_label(prefix, rest, shortest):
    for text, shown in (
        (f"clone {prefix}{rest} ok", "clone [REDACTED] ok"),
        (f"({prefix}{rest})", "([REDACTED])"),
        (f"x%3A{prefix}{rest}", "x%3A[REDACTED]"),
        (f"a\\n{prefix}{rest}", "a\\n[REDACTED]"),
    ):
        out = redact(text)
        assert rest not in out and "[REDACTED" in out
        # A rule that reads one too (AWS keys, long runs) keeps its marker.
        if _by_the_rules(f" {prefix}{rest} ") == f" {prefix}{rest} ":
            assert out == shown
        assert logs._KNOWN_TOKEN.search(text)[0] == prefix + rest
        assert logs.redact_tracked(text)[0] == redact(text)
    assert not logs._KNOWN_TOKEN.search(prefix + rest[: shortest - 1])
    # Never inside a longer word.
    assert not logs._KNOWN_TOKEN.search("a" + prefix + rest)


def test_known_tokens_of_an_exact_length():
    for prefix, rest, shortest in _TOKENS:
        if prefix[:4] in ("AI" + "za", "AK" + "IA", "AS" + "IA"):
            assert not logs._KNOWN_TOKEN.search(prefix + rest + "A")


@pytest.mark.parametrize(
    "text",
    [
        "password: accepted",
        "Failed password for root from 10.0.0.1 port 22 ssh2",
        'FATAL:  password authentication failed for user "app"',
        "token expired",
        "invalid token: unexpected end of input",
        "Unexpected token '}'",
        'secret "db-credentials" not found',
        "HEAD is now at 7af147430a1b2c3d4e5f60718293a4b5c6d7e8f9 Read",
        "request 550e8400-e29b-41d4-a716-446655440000 finished",
        "Pulled nginx@sha256:" + "e3b0c44298fc1c14" * 4,
        "nginx.service: Main process exited, code=exited, status=1/FAILURE",
        "snap-core20-2318.mount: Deactivated successfully.",
        "basic auth failed",
        'open() "/usr/share/nginx/html/favicon.ico" failed',
        "connecting to postgres://db.internal:5432/app",
        "GET https://host:8080/users/@me 200",
        "xapp-gtk3-module loaded",
        "xoxo-lovers.example.org resolved",
        # A name made of words, whatever it begins with.
        "Pulled reg.example/gl" + "pat-kubernetes-controller:1",
        "Pulled reg.example/ops/glagent-kubernetes-controller-RC1:1",
        "Pulled reg.example/hvs.release-controller-of-shop:v1.2",
        "Pulled reg.example/whsec_router/production/api:1",
        "Pulled reg.example/shop/api:xapp-2026-12-23-build-1234567",
        "Pulled reg.example/shop/api:xoxo-2026-12-23-build-1234567",
        "npm_config_cache=/var/cache/npm npm_lifecycle_event=start",
        "sk-learn 1.4 imported, sk-proj-config loaded",
        "hf_hub_download: retrying after 5s",
        "ya29.example resolved to 10.0.0.1",
        "a => b",
        "key => value",
        '"key" => "value"',
        "x >= 1",
        "password >= 8",
        "token <=> other",
        "max_tokens => 5",
        "token_type := bearer",
        'Failed to parse "token": "bad escape"',
        'Syntax error, "token": "identifier"',
        "pass: 12 fail: 3",
        "--- PASS: TestFoo (0.00s)",
        "proxy_pass http://backend:8080;",
        "PASS_MAX_DAYS 99999",
        "compass: north",
        "Enter passphrase for key '/root/.ssh/id_rsa':",
    ],
)
def test_ordinary_lines_are_read_by_the_rules_alone(text):
    assert logs._hidden_spans(text) == []


def test_redact_masks_all_that_the_rules_mask():
    """Seeded: on random texts, redact() is redact_tracked()'s text, that text
    is made of the characters not dropped, and none of them is one that the
    rules alone drop."""
    import random

    rng = random.Random(23)
    labels = ["password", "token", "pwd", "api_key", "key", "Authorization"]
    pieces = ['"', "'", '\\"', "\\", "=", ":", ": ", " ", " ", ",", "{", "}", "\n"]
    pieces += ["/", "-", "_", ".", "@", "@a.example.org", "x://u:", "%40", "[REDACTED]"]
    pieces += ["basic ", "bearer ", "msg", "AQ7BzZXRlY3JldGtleWV4"]
    pieces += ["=>", " => ", ":=", "[", "nil", "passphrase: ", "DB_PASS="]
    pieces += ['{"DB_PASS":"', '{\\"token" : "', "{:", "null.", "%3a", "@[2001:db8::1]"]
    pieces += [prefix + rest for prefix, rest, _ in _TOKENS[::4]]
    for _ in range(4000):
        parts = []
        for _ in range(rng.randint(3, 22)):
            kind = rng.random()
            if kind < 0.2:
                parts.append("S%dQ" % rng.randint(0, 20))
            elif kind < 0.4:
                parts.append(rng.choice(labels) + rng.choice(["=", ':"', "='", ""]))
            elif kind < 0.45:
                parts.append("x://u:S%dQ@h " % rng.randint(0, 20))
            else:
                parts.append(rng.choice(pieces))
        text = "".join(parts)
        shown, dropped = logs.redact_tracked(text)
        assert shown == redact(text)
        by_the_rules, kept = logs._redact_union(text, [])
        assert by_the_rules == _by_the_rules(text) == logs._rules_alone(text)
        assert set(range(len(text))) - dropped <= set(kept), text
        left = iter(shown)
        assert all(c in left for i, c in enumerate(text) if i not in dropped), text


@pytest.mark.parametrize(
    "text",
    [
        'token="' * 14000,
        "token='a \"b " * 8000,
        'token=\\"a ' * 10000,
        'token="' + "a  " * 33000,
        'token="a' + "'" * 100000,
        "xox" * 33000,
        "xoxb-" * 20000,
        "https://h/?q=" + "%20" * 33000,
        "gh" * 50000,
        ("gh" + "p_ ") * 20000,
        "SG." * 33000,
        "x" * 100000,
        "x://u:hunter2x@h " * 5900,
        _urls(6600),
        _urls(64) + " Pw00001" * 9900,
        "x://u:aaa@h " + "a" * 100000,
        " ".join("x://u:" + "a" * n + "@h" for n in range(3, 67)) + " " + "a" * 100000,
        " ".join("x://u:" + "ab-" * n + "a@h" for n in range(1, 65)) + " ab-" * 25000,
        "token=>" * 14000,
        "'token' => " * 9000,
        "token => 'a \"b " * 6000,
        "token" + " " * 100000,
        'token\\"' * 12000,
        "token=>" + "\\" * 100000,
        "token=>" + "\\n" * 50000,
        "DB_PASS=a " * 10000,
        "a_" * 50000,
        "a-pass" * 16000,
        "passphrase: " * 8000,
        "passphrase:" * 9000 + "x y",
        "a-pass=" * 14000 + "x y",
        "a-pass=1" + ")" * 100000,
        "a-pass=1," * 11000,
        "x://u:hunter2x@" + "h:1," * 25000,
        "token=>{:password => " * 4700,
        "token=>nil,a-" * 7700,
        "new-token=>" * 40000 + "x",
        "token=>Basic " * 7700,
        '{"db_pass":' * 9000,
        '{"db_pass":"{\\"token" : ' * 4300,
        "x://u:a%3ab@h " + "a%3ab " * 9900 + "%3a" * 13000,
    ],
    ids=lambda text: text[:12],
)
def test_redact_reads_100k_of_quotes_tokens_and_urls_in_linear_time(text):
    import time as time_module

    # Of up to 440,000 characters, and a slow machine counts the lines read.
    start = time_module.process_time()
    redact(text)
    assert time_module.process_time() - start < 5


@pytest.mark.parametrize(
    "text",
    [
        'password="' + "a b " * 65536 + '"',
        "password=\\'" + "a b " * 65536,
        "x://u:hunter2x@h " + "connection refused " * 14000,
    ],
    ids=lambda text: text[:12],
)
def test_redact_holds_a_few_bytes_for_each_character(text):
    """A position in 4 bytes, in the texts before and after a rule, and no
    backtracking state for each word of a value."""
    import tracemalloc

    tracemalloc.start()
    try:
        out = redact(text)
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert "a b a" not in out
    assert peak < 20 * len(text) + 2**20


EXCERPTS = [
    (
        'DB_PASS="' + "ab cd " * 20 + '" then the rest of the line ',
        40,
        "DB_PASS=[REDACTED]",
    ),
    ('DB_PASS="ab cd" then the rest', 30, 'DB_PASS=[REDACTED]" then the r'),
    ('DB_PASS="ab cd" then the rest', 20, 'DB_PASS=[REDACTED]" '),
    ("plain words", 5, "plain"),
    ("password=x then the rest", 24, "password=[REDACTED] then"),
]


@pytest.mark.parametrize("text, limit, shown", EXCERPTS)
def test_redact_excerpt_masks_a_value_in_its_own_place(text, limit, shown):
    assert logs.redact_excerpt(text, limit) == shown


def test_redact_excerpt_masks_the_spans_it_is_given():
    assert logs.redact_excerpt("ab cd ef", 5, [(3, 5)]) == "ab [R"
    assert logs.redact_excerpt("ab cd ef", 50, [(3, 5)]) == "ab [REDACTED] ef"
    # up to the text's end, however long the span
    assert logs.redact_excerpt("ab cd", 50, [(3, 90)]) == "ab [REDACTED]"


@pytest.mark.parametrize(
    "limit, shown",
    [(17, "DB_PASS=[REDACTED"), (21, 'DB_PASS=[REDACTED]" '), (99, None)],
)
def test_redact_excerpt_counts_a_character_as_its_escape(limit, shown):
    # The accent is 4 characters of the 21, as scrub.log_safe writes it.
    text = 'DB_PASS="a b" ' + "\u00e9 \u00e9 tail"
    whole = 'DB_PASS=[REDACTED]" ' + "\u00e9 \u00e9 tail"
    shown = whole if shown is None else shown
    if limit == 21:
        shown += "\u00e9"
    assert logs.redact_excerpt(text, limit, escaped=True) == shown


def test_an_excerpt_is_the_rules_excerpt_with_values_masked():
    """Seeded: whatever its length, an excerpt holds the text the rules alone
    leave, cut there, in which passages are masked."""
    import random

    rng = random.Random(20)
    pieces = [
        "DB_PASS=", "password=", '"', "'", " ", "ab", "Zq7", "=>", ", ", "\\",
        "PGPASSWORD: ", "x://u:Kx9mn4@h ", "Kx9mn4", '{"', '": "', '"}', "\u00e9",
    ]  # fmt: skip
    masked = 0
    for _ in range(3000):
        text = "".join(rng.choice(pieces) for _ in range(rng.randrange(4, 30)))
        limit = rng.randrange(1, 90)
        shown = logs.redact_excerpt(text, limit)
        by_the_rules = logs._rules_alone(text)[:limit]
        assert len(shown) <= limit
        masked += shown != by_the_rules
        at = 0
        for part in re.split(
            r"\[REDACTED(?:_BLOB)?\]", re.sub(r"\[[REDACT]*\Z", "", shown)
        ):
            found = by_the_rules.find(part, at)
            assert found >= 0, (text, limit)
            at = found + len(part)
    assert masked > 500


def test_the_fingerprint_reads_what_the_rules_leave():
    text = 'DB_PASS="ab cd" refused'
    assert logs.fingerprint(text) != logs.fingerprint(logs.redact(text))
    assert logs.fingerprint("token=ab refused") == logs.fingerprint("token=cd refused")


def test_redact_reads_an_escaped_quote_before_a_value():
    text = json.dumps({"msg": 'DB_PASS="' + ')ab7" retry'})
    assert redact(text) == '{"msg": "DB_PASS=[REDACTED]" retry"}'


def test_redact_reads_percent_escapes_in_either_case():
    text = "postgres://app:ab%3Acd7@db:5432/x got ab%3acd7"
    assert redact(text) == "postgres://app:[REDACTED]@db:5432/x got [REDACTED]"


@pytest.mark.parametrize("quote", ['"', "'"])
def test_redact_reads_a_quoted_key_to_its_closing_quote(quote):
    other = "'" if quote == '"' else '"'
    for value in ("ab cd=ef", other + "ab cd!"):
        text = "{" + quote + "DB_PASS" + quote + ":" + quote + value + quote + "}"
        assert redact(text) == "{" + quote + "DB_PASS" + quote + ":[REDACTED]}"


@pytest.mark.parametrize(
    "text, shown",
    [
        # A value that starts with a blank, its quotes telling its bounds.
        ("PGPASSWORD=' correct horse'", "PGPASSWORD=[REDACTED]'"),
        ('password="  two words " x', 'password=[REDACTED]" x'),
        ('password="\\ttwo words" x', 'password=[REDACTED]" x'),
        ('"token" => " two words" x', '"token" =>[REDACTED]" x'),
        ('password=" ,two words" x', 'password=[REDACTED]" x'),
        ('password=",two words" x', 'password=[REDACTED]" x'),
        (
            '{"msg":"password=\\" two words\\" failed"}',
            '{"msg":"password=[REDACTED]\\" failed"}',
        ),
        # The same, or punctuation, in JSON escaped once and twice.
        ('{\\"DB_PASS\\": \\"!sample word\\"}', '{\\"DB_PASS\\":[REDACTED]}'),
        ('{\\"DB_PASS\\": \\" sample word\\"}', '{\\"DB_PASS\\":[REDACTED]}'),
        ('{\\"password\\": \\"!sample word\\"}', '{\\"password\\":[REDACTED]}'),
        ('{\\"password\\": \\",sample word\\"}', '{\\"password\\":[REDACTED]}'),
        ('{\\"password\\": \\" sample word\\"}', '{\\"password\\":[REDACTED]}'),
        (
            r'{"m":"{\\\"token\\\":\\\"!two words\\\"}"}',
            r'{"m":"{\\\"token\\\":[REDACTED]}"}',
        ),
        # Cut before its closing quote.
        ('{\\"password\\": \\"!sample word', '{\\"password\\":[REDACTED] word'),
        # A backslash before `n` or `r` in a quoted value.
        ("PGPASSWORD='demo\\new phrase' psql", "PGPASSWORD=[REDACTED]' psql"),
        ("password='demo\\new phrase' x", "password=[REDACTED]' x"),
        ('password="demo\\run it" x', 'password=[REDACTED]" x'),
        ("password='\\new phrase' x", "password=[REDACTED]' x"),
        ("token => 'demo\\new phrase' x", "token=[REDACTED]' x"),
        ('{"password":"demo\\new phrase"}', '{"password=[REDACTED]}'),
        ('{"DB_PASS":"demo\\new phrase"}', '{"DB_PASS":[REDACTED]}'),
        ('{"password":"demo\\\\new phrase"}', '{"password=[REDACTED]}'),
        (
            '{"msg":"PGPASSWORD=\\"demo\\\\new phrase\\" x"}',
            '{"msg":"PGPASSWORD=[REDACTED]\\" x"}',
        ),
        # A quoted key's value that holds an assignment, or the other quote.
        ('{"password":"abc token=one two"}', '{"password=[REDACTED]=[REDACTED]}'),
        (
            '{"password":"prefix token=one\\"tail end"}',
            '{"password=[REDACTED]=[REDACTED]}',
        ),
        ('{"password":"can\'t hide"}', '{"password=[REDACTED]}'),
        ("{'token': 'say \"hi\" now'}", "{'token=[REDACTED]}"),
        # A label that ends in `_pass` is a counter by its name alone.
        ("db_pass=1234 x", "db_pass=[REDACTED] x"),
        ("db_pass=true", "db_pass=[REDACTED]"),
        ("DB_PASS=3.14", "DB_PASS=[REDACTED]"),
        ("DB_PASS=-1.5", "DB_PASS=[REDACTED]"),
        ('{"db_pass":1234}', '{"db_pass":[REDACTED]}'),
        ("smtp-pass: 12", "smtp-pass:[REDACTED]"),
        ("db.test_pass=1234", "db.test_pass=[REDACTED]"),
        ("my_spf_pass=1", "my_spf_pass=[REDACTED]"),
    ],
)
def test_redact_reads_blanks_backslashes_and_numbers_as_values(text, shown):
    assert redact(text) == shown
    assert logs.redact_tracked(text)[0] == shown


@pytest.mark.parametrize(
    "text",
    [
        # A quote that closes a string around the label opens no value.
        'msg="missing password: " error=EIO',
        'msg="missing password:" error="EIO"',
        'msg="missing password:" user "bob" refused',
        'msg="missing password:" "x" "y"',
        'print("password: " + "x" + " y")',
        'f("password:", "x y")',
        '{"prompt":"password:","user":" bob"}',
        '{"prompt":"password:" , "user":"bob"}',
        '{"m":"{\\"prompt\\":\\"password:\\", \\"user\\":\\"bob\\"}"}',
        'msg=\\"missing password:\\"\\n at \\"foo\\" x',
        'password=" " x',
        'level=info msg="no DB_PASS=" user="app"',
        'level=info msg="no DB_PASS =>" user="app"',
        "level=info msg='no token => ' user='app'",
        'a line\nmsg="missing password:" error=EIO path="/tmp"',
        "it's the password: ' said 'x'",
        '"a" "b" "password: " "c" "d"',
        # An empty value.
        '{\\"DB_PASS\\": \\"\\", \\"user\\": \\"bob\\"}',
        # Counters by their name.
        "unit_tests_pass=12 health_check_pass=3",
        "total.steps_pass: 4",
        "DKIM_PASS=-0.1 first_pass: 3",
        # A quote that closes a message, right after a label.
        'print("password: " + name + " y")',
        'print("no DB_PASS => " + name + " y")',
    ],
)
def test_redact_keeps_what_only_looks_like_a_value(text):
    assert logs._hidden_spans(text) == []


@pytest.mark.parametrize(
    "text",
    [
        "token='\\n" + "ab " * 20,
        'password="' + " " * 60 + ",",
        '{"token":\\" ' + "\\n" * 30,
        "DB_PASS=' x\\r",
        '{\\"DB_PASS\\": \\"! ',
        "'token' => ' ,",
        "test_" * 12,
        "spf_test-ci.",
        'password=". a" ',
        "DB_PASS='- a b",
        'token=\\". a\\" x ',
        'msg="password:" + ',
        "token => '. a ",
    ],
)
def test_redact_reads_loose_values_and_counters_in_linear_time(text):
    short, long = (text * (size // len(text)) for size in (12000, 48000))
    assert growth(redact, short, long) < LIMIT


WORDS = "Qm7x " + "Wk2z"
# How a quoted value may start: its quotes tell its bounds.
STARTS = [*" )]},;:|>\t", "  ", ". ", "- ", "+ ", ": ", ".", "-, "]


@pytest.mark.parametrize("start", STARTS)
@pytest.mark.parametrize("quote", ['"', "'"])
@pytest.mark.parametrize(
    "key", ["password=", "db.password: ", "DB_PASS=", "passphrase: ", ":token => "]
)
def test_redact_masks_a_quoted_value_however_it_starts(key, quote, start):
    value = quote + start + WORDS + quote
    for before, after in (
        ("", ""),
        ("retry 3 ", " for user=app"),
        ("a 'b' \"c\" ", ")"),
        ('it\'s "one" ', " then"),
        ('no " here\n', ""),
    ):
        text = before + key + value + after
        shown = redact(text)
        assert shown.startswith(before)
        assert shown.endswith("[REDACTED]" + quote + after)
        assert logs.redact_tracked(text)[0] == shown


@pytest.mark.parametrize("start", STARTS)
@pytest.mark.parametrize("key", ["password", "DB_PASS", "client_secret"])
@pytest.mark.parametrize("depth", [0, 1, 2, 3])
def test_redact_masks_a_value_in_json_however_it_starts(key, start, depth):
    member = json.dumps({"n": 1, key: start + WORDS, "user": "app"})
    bare = f'{key}="{start}{WORDS}" user=app'
    for text in (member, bare):
        for _ in range(depth):
            text = json.dumps({"msg": text})
        shown = redact(text)
        assert not {*"Q7W2"} & {*shown} and "app" in shown


@pytest.mark.parametrize("start", STARTS)
@pytest.mark.parametrize(
    "before, after",
    [
        # A string that holds single quotes, as Python writes it.
        ("token=\\'", "\\'"),
        ("{\\'token\\': \\'", "\\'}"),
        # In a list, and after line ends that are written.
        ("'token' => ['", "']"),
        ("'token' => [\"", '"]'),
        ('password="\\n', '"'),
        ('password="\\r\\n\\t', '"'),
    ],
)
def test_redact_masks_an_escaped_or_a_listed_value(before, after, start):
    shown = redact(before + start + WORDS + after + " user=app")
    assert not {*"Q7W2"} & {*shown} and shown.endswith(" user=app")


def test_redact_reads_on_from_a_quote_that_opens_no_value():
    text = 'msg="no password:" + token=". ' + WORDS + '" DB_PASS => ". ' + WORDS + '"'
    shown = redact(text)
    assert shown == ('msg="no password:" + token=[REDACTED]" DB_PASS =>[REDACTED]"')
    for text in (
        'print("password:" + f(token= \'. ' + WORDS + '\') + " y")',
        'print("no DB_PASS => " + {:token => \'. ' + WORDS + '\'} + " y")',
    ):
        assert not [word for word in WORDS.split() if word in redact(text)]


def test_a_value_read_whole_hides_no_label_from_the_others():
    """A quoted value read whole can hold the next label: the other readings go
    on beside it, so what that label announces is masked too."""
    text = "'ssh-pass':=' x \\'password\\'=>',:S0Q' y"
    assert "S0Q" not in redact(text)


@pytest.mark.parametrize(
    "text",
    [
        "Token: ab",
        "BEARER abc",
        "Proxy-AUTHORIZATION: NTLM abc",
        "BASIC " + base64.b64encode(b"a:b").decode(),
        "to\u212aen=ab \u212aey=" + "a1B2" * 6,
        "pa\u017f\u017fword=ab",
        "-----BEGIN " + "PRIVATE KEY-----",
        "x://u:ab@h and a@b.example",
        "AK" + "IA" + "ABCDEFGH23456789",
        "nothing here " + "a1" * 30,
    ],
)
def test_the_rules_a_text_is_spared_would_change_nothing(text):
    assert logs._rules_alone(text) == _by_the_rules(text)
    assert logs.redact(text) == logs.redact_tracked(text)[0] != text


def test_a_plain_line_is_read_by_one_rule():
    assert len(logs._RULE_HINTS) == len(logs._REDACTIONS)
    assert len(logs._rules_for("GET /index.html 200")) == 1
    assert len(logs._rules_for("\u00e9t\u00e9 \u4f60\u597d")) == 1


def test_the_odd_letters_are_all_that_python_takes_for_ascii():
    import sys

    letter = re.compile("(?i)[a-z]")
    for code in range(128, sys.maxunicode + 1):
        odd = bool(logs._ODD_LETTERS.match(chr(code)))
        assert odd == bool(letter.match(chr(code))), hex(code)
    assert logs._rules_for("\u212a") is logs._REDACTIONS
