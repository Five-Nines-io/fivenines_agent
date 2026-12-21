"""Tests for Brique A: incident journald capture -> enriched digest.

Pure helpers (redact, fingerprint, severity, build_digest) are tested directly;
_capture_entries mocks subprocess.run; build_capture_bundle injects the entries
seam. No real journald is touched.
"""

import base64
import json
import re
from unittest.mock import MagicMock, patch

import pytest

from fivenines_agent import logs
from fivenines_agent.logs import (
    build_capture_bundle,
    build_digest,
    fingerprint,
    redact,
    severity_from_priority,
)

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


def test_capture_entries_applies_multiline_assembly():
    stdout = "\n".join(
        [
            json.dumps(
                {"PRIORITY": "3", "MESSAGE": "Traceback (most recent call last):"}
            ),
            json.dumps({"PRIORITY": "3", "MESSAGE": "  File 'app.py', line 1"}),
            json.dumps({"PRIORITY": "3", "MESSAGE": "TypeError: bad"}),
        ]
    )
    with patch.object(logs.subprocess, "run", return_value=_result(stdout=stdout)):
        entries = logs._capture_entries("u", None, 100)
    assert len(entries) == 1
    assert "TypeError: bad" in entries[0]["message"]


# --- _capture_entries (subprocess seam) ---


def _result(returncode=0, stdout="", stderr=""):
    return MagicMock(returncode=returncode, stdout=stdout, stderr=stderr)


def test_capture_entries_parses_json_skips_garbage():
    stdout = "\n".join(
        [
            json.dumps({"PRIORITY": "3", "MESSAGE": "boom"}),
            "",  # blank
            "not json",  # bad
            json.dumps(["array", "not", "dict"]),  # non-dict
            # binary MESSAGE (byte array): decoded, not dropped (mirrors the
            # systemd collector's journal-tail handling)
            json.dumps({"PRIORITY": "6", "MESSAGE": [104, 105]}),
            json.dumps({"PRIORITY": "6", "MESSAGE": [999999]}),  # undecodable
            json.dumps({"PRIORITY": "6", "MESSAGE": ""}),  # empty: skipped
            json.dumps({"PRIORITY": "4", "MESSAGE": "warn here"}),
        ]
    )
    with patch.object(
        logs.subprocess, "run", return_value=_result(stdout=stdout)
    ) as run:
        entries = logs._capture_entries("nginx.service", 1000, 500)
    assert entries == [
        {"priority": "3", "message": "boom"},
        {"priority": "6", "message": "hi"},
        {"priority": "4", "message": "warn here"},
    ]
    # timeout + clean env are passed (the two learnings).
    _, kwargs = run.call_args
    assert kwargs["timeout"] == logs._CAPTURE_TIMEOUT
    assert "env" in kwargs


def test_capture_entries_clamps_lines_to_ceiling():
    # A huge backend-supplied `lines` is clamped so journalctl can't buffer an
    # unbounded slice in RAM (OOM DoS).
    with patch.object(logs.subprocess, "run", return_value=_result(stdout="")) as run:
        logs._capture_entries("u", None, 10**9)
    cmd = run.call_args[0][0]
    assert cmd[cmd.index("-n") + 1] == str(logs._MAX_CAPTURE_LINES)


def test_capture_entries_non_numeric_lines_falls_back():
    with patch.object(logs.subprocess, "run", return_value=_result(stdout="")) as run:
        logs._capture_entries("u", None, "garbage")
    cmd = run.call_args[0][0]
    assert cmd[cmd.index("-n") + 1] == str(logs._DEFAULT_LINES)


def test_capture_entries_since_epoch_becomes_at_arg():
    with patch.object(logs.subprocess, "run", return_value=_result(stdout="")) as run:
        logs._capture_entries("u", 1700000000, 100)
    cmd = run.call_args[0][0]
    assert "--since" in cmd and "@1700000000" in cmd


def test_capture_entries_since_string_passthrough_and_bool_ignored():
    with patch.object(logs.subprocess, "run", return_value=_result(stdout="")) as run:
        logs._capture_entries("u", "2 hours ago", 100)
    assert "2 hours ago" in run.call_args[0][0]
    with patch.object(logs.subprocess, "run", return_value=_result(stdout="")) as run:
        logs._capture_entries("u", True, 100)
    assert "--since" not in run.call_args[0][0]


def test_capture_entries_timeout_returns_none():
    import subprocess as _sp

    with patch.object(
        logs.subprocess, "run", side_effect=_sp.TimeoutExpired("journalctl", 30)
    ):
        assert logs._capture_entries("u", None, 100) is None


def test_capture_entries_nonzero_exit_returns_none():
    with patch.object(
        logs.subprocess, "run", return_value=_result(returncode=1, stderr="nope")
    ):
        assert logs._capture_entries("u", None, 100) is None


def test_capture_entries_generic_exception_returns_none():
    with patch.object(logs.subprocess, "run", side_effect=OSError("boom")):
        assert logs._capture_entries("u", None, 100) is None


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
        _entries_fn=lambda *a: [],
    )
    assert bundle["capture_id"] == "cap-1"
    assert bundle["posture"] == "digest"
    assert bundle["raw"] is None
    assert bundle["truncated"] is False
    assert bundle["digest"]["counts"] == {"error": 0, "warn": 0, "info": 0}
    assert bundle["redaction"] == {"version": 1, "applied": True, "best_effort": True}


def test_bundle_with_entries_builds_digest():
    entries = [{"priority": "3", "message": "kernel panic"}]
    bundle = build_capture_bundle(
        {"capture_id": "cap-2", "unit": "u"}, _entries_fn=lambda *a: entries
    )
    assert bundle["digest"]["counts"]["error"] == 1
    assert bundle["digest"]["fingerprints"][0]["severity"] == "error"
    assert bundle["truncated"] is False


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
    start = time_module.monotonic()
    out = redact(f"prefix {long_token} suffix")
    elapsed = time_module.monotonic() - start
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
    "text, shown",
    [
        # A bare key's quoted value is read by the generic rule alone, as on
        # main: up to its first blank or quote.
        ('password="two words"', "words"),
        ("token='two words' user=alice", "words"),
        ('password=" leading space" user=alice', "leading space"),
        ('password=" leading space" user=alice', "leading space"),
        ('{"msg":"password=\\"!demo\\" failed"}', "!demo"),
        # The generic rule takes the backslash of an escaped quote, which
        # then closes the quoted value around it.
        ('{"password":"prefix token=one\\"tail end"}', "tail end"),
        # A value behind an escaped quote that punctuation follows, and a key
        # behind an encoded newline (pretty-printed JSON inside a string).
        ('{"msg":"{\\"password\\":\\"!sample\\"}"}', "!sample"),
        ('{"msg":"{\\n  \\"password\\": \\"sample\\"\\n}"}', "sample"),
        # A quoted key's value not closed on its line (cut, or a backslash
        # before a newline) is masked up to its first blank or quote only.
        ('{"authorization":"Wq4 zRt8', "zRt8"),
        ('{"passwd":"Ab1 Cd2\\', "Cd2"),
        ('{"token": "Ab1 Cd2\\\nmore"}', "Cd2"),
        # So does an assignment inside a quoted value (it could be the next
        # field's: `token="cut error=EIO path="/tmp"`).
        ('{"password":"abc token=one two three"}', "two three"),
        ('password="ab cd token=x"', "cd"),
        # The other quote ends a quoted key's value too.
        ('{"password":"can\'t hide"}', "hide"),
        ("{'token': 'say \"hi\" now'}", "now"),
    ],
)
def test_redact_keeps_the_known_limits_of_the_previous_rules(text, shown):
    """Known limits, unchanged: these words were shown before too."""
    assert shown in _previous_redact(text)
    assert shown in redact(text)


def test_redact_reads_escaped_values_of_three_depths_in_linear_time():
    """Values behind escaped quotes that never close, ever deeper: with any
    depth allowed, each read rescanned the text after it (2.8 s for 141 KB).
    Only runs of 1, 3 and 7 backslashes open such a value."""
    import time as time_module

    text = "".join(
        '{\\"token\\":' + "\\" * (2 * depth + 1) + '"a b ' for depth in range(400)
    )
    start = time_module.monotonic()
    redact(text)
    assert time_module.monotonic() - start < 2
    # A run of 5 opens nothing: read as before.
    text = r'{"msg":"{\"token\":\\\\\"Kw5 Rp8\\\\\"}"}'
    assert redact(text) == text


def test_redact_reads_a_list_of_quoted_labels_in_linear_time():
    """Quoted labels with no assignment after them (a JSON list of field
    names) do not run the lookbehinds of a quoted key's context."""
    import time as time_module

    text = json.dumps({"fields": ["pwd", "token"] * 250000})
    start = time_module.monotonic()
    out = redact(text)
    assert time_module.monotonic() - start < 2
    assert out == text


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
    "text",
    [
        'token="' * 20000,
        'token=\\"' * 15000,
        '"password":' * 10000 + '"x',
        "password='" * 15000 + "\\",
        '"token"' * 20000,
        'key"' * 30000,
        "pwd" + "\\" * 100000,
        ("token=" + "\\" * 30 + '"a ') * 3000,
        ("key" + "\\" * 50 + ": " + "\\" * 50 + "x ") * 2000,
        "token=" + '\\\\"' * 30000,
        'pwd=\\"' + "\\" * 200000,
        'pwd=\\\\\\"' + "a\\\\\\\\" * 40000,
        ('token=\\"' + "\\" * 40 + '" ') * 3000,
        'token=\\\\\\"' + ("\\" * 7 + "x") * 30000,
        "pwd=" + "token=" * 30000,
        'token="' + "token " * 30000,
        'password="' + ("token" + " " * 50) * 3000,
        ("pwd" + "\\t" * 500 + " ") * 300,
        ("pwd='a'") * 40000,
        ('token:"' + "x" * 50 + '"y') * 3000,
        'p="' + '\\"' * 100000,
        '"' + "password" * 30000,
        ('"token' + "\\" * 30 + "'x ") * 3000,
    ],
    # Short ids: pytest puts the id in PYTEST_CURRENT_TEST, which Windows
    # caps at 32767 characters.
    ids=lambda text: text[:30],
)
def test_redact_stays_linear_on_quoted_keys(text):
    """A quoted value is read up to its closing quote or the text's end and
    never fails once opened, so no input makes the rule rescan: redact()
    runs on the watchdog-bounded collection loop."""
    import time as time_module

    start = time_module.monotonic()
    redact(text)
    assert time_module.monotonic() - start < 2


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

    start = time_module.monotonic()
    redact(text)
    assert time_module.monotonic() - start < 2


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
