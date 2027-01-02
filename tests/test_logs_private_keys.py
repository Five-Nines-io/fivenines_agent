"""A private key in a log goes from its first line to its last.

Every key here is made by the test: none is written in the repository."""

import json

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa

from fivenines_agent import log_signals, logs, systemd
from fivenines_agent.logs import KeyLines, redact
from tests.fake_journalctl import FakeJournalctl
from tests.linear_time import LIMIT, growth

PEM = serialization.Encoding.PEM
FORMATS = serialization.PrivateFormat
PLAIN = serialization.NoEncryption()


def _pems():
    small = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    curve = ec.generate_private_key(ec.SECP256R1())
    keys = [
        (small, FORMATS.TraditionalOpenSSL, PLAIN),
        (small, FORMATS.PKCS8, PLAIN),
        (small, FORMATS.PKCS8, serialization.BestAvailableEncryption(b"made up")),
        # With its Proc-Type and DEK-Info lines, then an empty one.
        (
            small,
            FORMATS.TraditionalOpenSSL,
            serialization.BestAvailableEncryption(b"made up"),
        ),
        (small, FORMATS.OpenSSH, PLAIN),
        (curve, FORMATS.TraditionalOpenSSL, PLAIN),
        (curve, FORMATS.PKCS8, PLAIN),
        (ed25519.Ed25519PrivateKey.generate(), FORMATS.PKCS8, PLAIN),
        (ed25519.Ed25519PrivateKey.generate(), FORMATS.OpenSSH, PLAIN),
    ]
    return [key.private_bytes(PEM, *how).decode() for key, *how in keys]


@pytest.fixture(scope="module")
def pems():
    return _pems()


def _body(pem):
    """Its lines in base64: not its first, its last, nor a `DEK-Info: ` one."""
    return [line for line in pem.splitlines() if line and not {*"-:"} & {*line}]


def _between(pem):
    """What stands between its first line and its last."""
    return pem.partition("\n")[2].partition("-----END")[0]


def _shows(out, pem):
    """The lines of the key, or their last 12 characters, that `out` holds."""
    return [line for line in _body(pem) if line in out or line[-12:] in out]


def _logged(lines, source="1", keys=None):
    """What is left of `lines`, each one an entry of its own."""
    keys = keys or KeyLines()
    return [redact(line, keys.hidden(source, line)) for line in lines]


@pytest.mark.parametrize(
    "written",
    [
        lambda pem: pem,
        lambda pem: pem.replace("\n", "\r\n"),
        lambda pem: pem.replace("\n", " "),
        lambda pem: pem.replace("\n", "|"),
        lambda pem: pem.replace("\n", "<br>"),
        lambda pem: json.dumps({"msg": "read", "data": pem}),
        lambda pem: json.dumps({"m": json.dumps({"data": pem})}),
        lambda pem: "TLS_CERT='" + pem + "' x",
        lambda pem: "".join("web | " + line + "\n" for line in pem.splitlines()),
        # Its end is missing: cut right after its last line.
        lambda pem: pem[: pem.index("-----END")],
        lambda pem: json.dumps(pem[: pem.index("-----END")]),
        lambda pem: pem[: pem.index("-----END")] + "\nrefused by the server",
        # Its start is missing.
        lambda pem: pem.partition("\n")[2],
        lambda pem: json.dumps(pem.partition("\n")[2]),
        # Both are.
        lambda pem: _between(pem),
        lambda pem: json.dumps(_between(pem)),
        lambda pem: json.dumps({"data": _between(pem).strip() + "\r\nx y"}),
        lambda pem: json.dumps({"m": json.dumps({"data": _between(pem)})}),
    ],
)
def test_a_key_in_one_text_goes_whole(pems, written):
    for pem in pems:
        text = written(pem)
        out = redact(text)
        assert not _shows(out, pem)
        assert logs.redact_tracked(text)[0] == out
        assert redact("before it\n" + text + "\nafter it") == (
            "before it\n" + out + "\nafter it"
        )


def test_a_key_line_by_line_goes_whole(pems):
    for pem in pems:
        out = _logged(["reading it", *pem.splitlines(), "done"])
        assert not _shows("\n".join(out), pem)
        assert (out[0], out[-1]) == ("reading it", "done")


@pytest.mark.parametrize(
    "prefix", ["2026-12-29T10:00:00Z INFO ", "web | ", "level=info msg=", '  "']
)
def test_a_key_whose_lines_have_a_prefix(pems, prefix):
    for pem in pems:
        out = _logged([prefix + line for line in pem.splitlines()])
        assert not _shows("\n".join(out), pem)
        assert all(line.startswith(prefix) for line in out)


LOGRUS = 'time="2026-12-29T10:00:%02dZ" level=error msg="%s"'


@pytest.mark.parametrize(
    "written",
    [
        lambda n, line: LOGRUS % (n % 60, line),
        lambda n, line: f'msg="{line}"',
        lambda n, line: f"msg='{line}' x=1",
        lambda n, line: f"b'{line}'",
        lambda n, line: f"b'{line}\\n'",
        lambda n, line: f"[{n + 8:4}] {line}",
        lambda n, line: f'msg="{line}" caller={"ab"[n % 2]}',
        lambda n, line: f"{line} <- {n}",
    ],
)
def test_a_key_in_the_lines_of_a_logger(pems, written):
    """What the logger writes stays, but for the lines of the key; and so when
    the reading starts in the middle of the key."""
    for pem in pems:
        lines = [written(n, line) for n, line in enumerate(pem.splitlines())]
        start = written(7, "KEY").partition("KEY")[0][:3]
        end = "<- " if "<- " in lines[0] else ""
        out = _logged(lines)
        assert not _shows("\n".join(out), pem)
        assert all(line.startswith(start) and end in line for line in out)
        assert not _shows(redact("\n".join(lines[:-1])), pem)
        if len(_body(pem)) > 1:
            assert not _shows("\n".join(_logged(lines[-3:])), pem)


@pytest.mark.parametrize("name", ["TLS_KEY=", "INFO loaded key: ", 'KEY="'])
@pytest.mark.parametrize("prefix", ["web  | ", "2026-12-29T10:00:01Z ", ""])
def test_a_key_whose_first_line_starts_with_its_name(pems, prefix, name):
    """The full lines of the key tell what the logger writes before each. The
    program writes others between them."""
    for pem in pems:
        first, *lines = pem.splitlines()
        out = _logged([prefix + name + first])
        keys, token = KeyLines(), "at=" + "aB3dE5gH" * 8 + " open"
        out = _logged([prefix + name + first], keys=keys)
        for line in lines:
            out += _logged([prefix + line, token, "GET / 200"], keys=keys)
        assert not _shows("\n".join(out), pem)
        assert all(line.startswith(prefix) for line in out[1::3])
        assert out.count("GET / 200") == len(lines)


def test_the_lines_of_a_logger_after_a_key_cut_short():
    """No last line: what the logger writes next stays."""
    lines = [LOGRUS % (n % 60, f"request {n} done") for n in range(40)]
    lines += ["can't open it", 'can"t', "it's read"]
    for first in (BEGIN, LOGRUS % (0, BEGIN), "web | KEY=" + BEGIN):
        assert _logged([first, *lines])[1:] == lines


def test_a_key_between_the_lines_of_others(pems):
    """Another program's words stay, and so do those of the same one."""
    for pem in pems:
        keys, seen = KeyLines(), []
        for line in pem.splitlines():
            seen += _logged([line, "GET / 200"], "1", keys)
            assert _logged(["ready"], "2", keys) == ["ready"]
        assert not _shows("\n".join(seen), pem)
        assert seen.count("GET / 200") == len(pem.splitlines())


def test_a_key_read_from_its_middle(pems):
    """What starts to read the log there never saw its first line."""
    for pem in pems:
        body = _body(pem)
        out = _logged(body[-2:] + [pem.splitlines()[-1], "done"])
        if len(body) > 1:
            assert not _shows("\n".join(out), pem)
        assert out[-1] == "done"


def test_a_key_in_entries_of_several_lines(pems):
    for pem in pems:
        lines = pem.splitlines()
        for cut in range(1, len(lines)):
            chunks = ["\n".join(lines[:cut]), "\n".join(lines[cut:]) + "\nend of it"]
            out = _logged(chunks)
            assert not _shows("\n".join(out), pem)
            assert out[1].endswith("end of it")


def test_a_key_that_never_ends_is_followed_for_a_while(monkeypatch):
    header = "-----BEGIN " + "PRIVATE KEY-----"
    monkeypatch.setattr(logs, "_KEY_LINES_MAX", 3)
    out = _logged([header, "ready", "two words", "ready", "ready"])
    assert out == [
        "[REDACTED_PRIVATE_KEY]",
        "[REDACTED]",
        "two words",
        "[REDACTED]",
        "ready",
    ]


def test_only_so_many_programs_are_followed(monkeypatch):
    header = "-----BEGIN " + "PRIVATE KEY-----"
    monkeypatch.setattr(logs, "_KEY_SOURCES_MAX", 2)
    keys = KeyLines()
    for source in "abc":
        _logged([header], source, keys)
    assert [_logged(["ab12"], source, keys)[0] for source in "abc"] == [
        "ab12",
        "[REDACTED]",
        "[REDACTED]",
    ]


@pytest.mark.parametrize(
    "lines",
    [
        # A digest alone on its line is no line of a key.
        ["3b1f" * 16, "done"],
        ["x" * 80 + " words", "done"],
        # A certificate, public, says where it begins.
        ["-----BEGIN CERTIFICATE-----", "ready", "-----END CERTIFICATE-----", "done"],
        ["", "done"],
    ],
)
def test_ordinary_lines_are_no_key(lines):
    keys = KeyLines()
    assert [keys.hidden("1", line) for line in lines] == [[]] * len(lines)


FULL = "Ab3" * 21 + "x"


@pytest.mark.parametrize(
    "text",
    [
        # Not the length of a last line.
        FULL + "\\nready",
        # Not alone on its line.
        FULL + "\\ndone now",
        # Of what is public.
        FULL + "\\nab12\\n-----END CERTIFICATE-----",
        FULL + "\\r\\nab12\\r\\n-----END PUBLIC KEY-----",
        # After a digest.
        "3b1f" * 16 + "\\ndone",
    ],
)
def test_a_word_after_a_long_one_is_no_line_of_a_key(text):
    assert redact(text) == "[REDACTED_BLOB]" + text[64:]
    for end in ("\\n", "\\r"):
        assert redact(FULL + end + "ab12") == f"[REDACTED_BLOB]{end}[REDACTED]"


@pytest.mark.parametrize(
    "width, last, is_key",
    [
        (64, "ab12", True),
        (64, "ab", False),
        (70, "ab12", True),  # the full lines of OpenSSH: an even total is enough
        (70, "ab1", False),
        (76, "ab12", True),
        (76, "ab", False),
    ],
)
def test_the_last_line_has_the_length_its_full_ones_ask(width, last, is_key):
    full = ("Ab3" * 26)[: width - 1] + "x"
    shown = redact(full + "\\n" + last)
    assert (last not in shown) == is_key


def test_a_capture_holds_no_line_of_a_key(pems, monkeypatch):
    """As journalctl gives it: an entry for each line, between those of others."""
    for pem in pems:
        entries = []
        fields = {"_SYSTEMD_UNIT": "a.service", "__REALTIME_TIMESTAMP": "1000000"}
        fields["PRIORITY"] = "3"
        for line in pem.splitlines():
            entries.append({"_PID": "7", "MESSAGE": line, **fields})
            entries.append({"_PID": "8", "MESSAGE": "ready", **fields})
        monkeypatch.setattr(logs, "_journalctl", FakeJournalctl(entries))
        bundle = logs.build_capture_bundle({"unit": "a.service", "capture_id": "c"})
        given = [json.dumps(entry).encode() for entry in entries]
        monkeypatch.setattr(
            log_signals, "_run", lambda *a, given=given: (x for x in given)
        )
        signals = log_signals.collect_log_signals(["a.service"], _now=lambda: 2)
        for sent in (bundle, signals):
            text = json.dumps(sent)
            assert not _shows(text, pem)
            assert '"ready"' in text


def test_the_fingerprint_of_a_line_of_a_key_stays(pems):
    line = _body(pems[0])[-1]
    entry = {"priority": "3", "message": line, "hidden": [(0, len(line))]}
    digest, _ = logs.build_digest([entry])
    assert digest["fingerprints"][0]["fp"] == logs.fingerprint(line)
    assert digest["fingerprints"][0]["excerpt"] in ("[REDACTED]", "[REDACTED_BLOB]")


BEGIN, END = ("-----%s " % word + "PRIVATE KEY-----" for word in ("BEGIN", "END"))


@pytest.mark.parametrize(
    "text",
    [BEGIN, END, BEGIN + "\n", BEGIN + "\nab12", "ab\n" + END, "ab12\n", "-----BEGIN "]
    + ["Ab3x" * 16 + "\\n", "Ab3x" * 16 + "\\nab12", "\\n\\r", "Ab3x" * 16 + " "],
)
def test_many_keys_are_read_in_linear_time(text):
    short, long = (text * (size // len(text)) for size in (16384, 65536))
    assert growth(redact, short, long) < LIMIT
    assert growth(lambda t: KeyLines().hidden("1", t), short, long) < LIMIT


def test_a_logger_whose_number_is_missing(pems):
    """No number where the first line had one: not that logger's line."""
    first, *_, end = pems[0].splitlines()
    out = _logged(["12 " + first, "x ab12", "34 ab12", "56 " + end])
    assert out[1:3] == ["x ab12", "34 [REDACTED]"]


def test_a_logger_that_pads_its_numbers():
    out = _logged(["[   9] " + BEGIN, "[  10] ab12", "[ 100] two words"])
    assert out[1:] == ["[  10] [REDACTED]", "[ 100] two words"]


def test_an_indented_key_joined_to_the_line_before_it(pems, monkeypatch):
    """The lines of a trace are joined into one entry: the key's stay masked."""
    for pem in pems:
        lines = ["Traceback (most recent call last):", '  data = """']
        lines += ["  " + line for line in pem.splitlines()] + ["ValueError: bad"]
        entries = [{"_PID": "7", "PRIORITY": "3", "MESSAGE": line} for line in lines]
        monkeypatch.setattr(logs, "_journalctl", FakeJournalctl(entries))
        (entry,), _ = logs._capture_entries("a.service", None, 100)
        out = redact(entry["message"], entry["hidden"])
        assert not _shows(out, pem)
        assert out.startswith("Traceback") and out.endswith("ValueError: bad")
        last = _body(pem)[-1]
        assert last in [entry["message"][a:b] for a, b in entry["hidden"]]


def test_the_first_line_of_a_joined_entry_can_be_a_key(pems, monkeypatch):
    first, *body, _ = pems[1].splitlines()
    lines = [first, body[-1], "  at frame 1"]
    entries = [{"_PID": "7", "PRIORITY": "3", "MESSAGE": line} for line in lines]
    monkeypatch.setattr(logs, "_journalctl", FakeJournalctl(entries))
    entries, _ = logs._capture_entries("a.service", None, 100)
    assert body[-1] not in redact(entries[1]["message"], entries[1]["hidden"])


def test_programs_without_a_pid_are_told_by_their_name(monkeypatch):
    entries = [
        {"SYSLOG_IDENTIFIER": "web", "MESSAGE": BEGIN},
        {"SYSLOG_IDENTIFIER": "worker", "MESSAGE": "ready"},
        {"SYSLOG_IDENTIFIER": "web", "MESSAGE": "ab12"},
    ]
    monkeypatch.setattr(logs, "_journalctl", FakeJournalctl(entries))
    read, _ = logs._capture_entries("a.service", None, 100)
    out = [redact(entry["message"], entry.get("hidden")) for entry in read]
    assert out[1:] == ["ready", "[REDACTED]"]


@pytest.mark.parametrize("known", [{"_PID": "7"}, {"CONTAINER_ID": "c1"}])
def test_a_known_program_is_followed_whatever_name_it_gives(known):
    """One program, on some of its lines with a name and on others without."""
    source = logs.journal_source(known)
    assert logs.journal_source({**known, "SYSLOG_IDENTIFIER": "web"}) == source
    named = [logs.journal_source({"SYSLOG_IDENTIFIER": n}) for n in ("a", "b")]
    assert len({source, *named}) == 3


def _tail(monkeypatch, entries):
    """The failure tail of a unit that wrote *entries*, as journalctl gives as
    many of the last ones as it is asked for."""

    def run(args, **kwargs):
        asked = int(args[args.index("-n") + 1])
        return "\n".join(map(json.dumps, entries[-asked:])), None

    monkeypatch.setattr(systemd, "_run_journalctl", run)
    monkeypatch.setattr(systemd.journal_policy, "unit_allowed", lambda unit: True)
    return systemd.SystemdCollector()._journal_tail("a.service")


@pytest.mark.parametrize("after", range(systemd.JOURNAL_TAIL_LINES + 1))
def test_a_failure_tail_holds_no_line_of_a_key(pems, monkeypatch, after):
    """Wherever the tail begins: on the key's first lines, or on its last."""
    ended = [{"_PID": "7", "MESSAGE": f"stopped {n}"} for n in range(after)]
    for pem in pems:
        entries = [{"_PID": "7", "MESSAGE": line} for line in pem.splitlines()]
        shown = _tail(monkeypatch, entries + ended)
        assert not _shows("\n".join(shown), pem)
        assert [m for m in shown if "stopped" in m] == [e["MESSAGE"] for e in ended]
        assert len(shown) == min(systemd.JOURNAL_TAIL_LINES, len(entries + ended))


def test_a_failure_tail_follows_each_program(pems, monkeypatch):
    for pem in pems:
        entries = []
        for line in pem.splitlines():
            entries.append({"_PID": "7", "MESSAGE": line})
            entries.append({"_PID": "8", "MESSAGE": "ready"})
        shown = _tail(monkeypatch, entries)
        assert not _shows("\n".join(shown), pem)
        assert shown.count("ready") == 3


def test_a_failure_tail_tells_programs_without_a_pid_by_their_name(monkeypatch):
    entries = [
        {"SYSLOG_IDENTIFIER": "web", "MESSAGE": BEGIN},
        {"SYSLOG_IDENTIFIER": "worker", "MESSAGE": "ready"},
        {"SYSLOG_IDENTIFIER": "web", "MESSAGE": "ab12"},
    ]
    assert _tail(monkeypatch, entries)[1:] == ["ready", "[REDACTED]"]
