"""SNMP template reads (agent #361, SNMP.3; design section 2 of the server's
docs/designs/snmp-templates.md): validation, the commands, the results,
the schedule and the batch budget. The contract fixture's round trip is
tests/test_snmp_reads_contract.py."""

import subprocess
import sys
import threading
import time
from concurrent.futures import Future, ThreadPoolExecutor
from unittest.mock import patch

import pytest

from fivenines_agent import snmp
from fivenines_agent.snmp import (
    DEFAULT_EVERY,
    DEFAULT_MAX_ROWS,
    MAX_READS,
    MAX_READS_SCANNED,
    OID_SYS_OBJECT_ID,
    SNMP_TIMEOUT,
    SNMPCollector,
    _closes_quote,
    _late,
    _parse_reads,
    _print_diagnostics,
    _run_read_cmd,
    _stream_snmp_cmd,
    _Ticket,
    _varbinds,
    _walk_column,
)


SYSTEM = """\
.1.3.6.1.2.1.1.5.0 = STRING: "APNAS"
.1.3.6.1.2.1.1.1.0 = STRING: "Linux APNAS"
.1.3.6.1.2.1.1.3.0 = Timeticks: (100) 0:00:01.00
.1.3.6.1.2.1.1.2.0 = OID: .1.3.6.1.4.1.8072.3.2.10
"""
IFTABLE = """\
.1.3.6.1.2.1.2.2.1.1.1 = INTEGER: 1
.1.3.6.1.2.1.2.2.1.10.1 = Counter32: 10
"""
POLL = {
    OID_SYS_OBJECT_ID: SYSTEM,
    snmp.IF_TABLE_PREFIX: IFTABLE,
    snmp.IF_XTABLE_PREFIX: "",
}

GET = {"id": "ups.status", "get": ["1.3.6.1.2.1.33.1.2.1.0"], "every": 300}
GET_OUT = ".1.3.6.1.2.1.33.1.2.1.0 = INTEGER: 2\n"
WALK = {
    "id": "printer.supplies",
    "walk": "1.3.6.1.2.1.43.11.1.1",
    "columns": [6, 9],
    "max_rows": 64,
}
WALK_OUT = {
    "1.3.6.1.2.1.43.11.1.1.6": (
        '.1.3.6.1.2.1.43.11.1.1.6.1.1 = STRING: "Black Toner"\n'
        '.1.3.6.1.2.1.43.11.1.1.6.1.2 = STRING: "Waste Toner"\n'
    ),
    "1.3.6.1.2.1.43.11.1.1.9": (
        ".1.3.6.1.2.1.43.11.1.1.9.1.1 = INTEGER: 63\n"
        ".1.3.6.1.2.1.43.11.1.1.9.1.2 = INTEGER: -3\n"
        ".1.3.6.1.2.1.43.11.1.1.9.1.3 = INTEGER: 5\n"
    ),
}
WALK_ROWS = {
    "rows": {
        "1.1": {"6": "Black Toner", "9": "63"},
        "1.2": {"6": "Waste Toner", "9": "-3"},
    },
    "truncated": False,
}
TIMEOUT = {"type": "timeout", "message": "Timeout: No Response from 10.0.0.1"}


@pytest.fixture(autouse=True)
def _reset():
    for name in (
        "_last_poll_times",
        "_last_results",
        "_polling_keys",
        "_in_flight",
        "_read_state",
    ):
        setattr(SNMPCollector, name, {})
    yield
    for name in (
        "_last_poll_times",
        "_last_results",
        "_polling_keys",
        "_in_flight",
        "_read_state",
    ):
        setattr(SNMPCollector, name, {})


class _Clock:
    def __init__(self, now=1000.0):
        self.now = now

    def monotonic(self):
        return self.now


class FakeCLI:
    """_run_snmp_cmd answering by the command's last argument: a stdout, an
    error dict, or a callable(cmd, args, timeout, on_timeout)."""

    def __init__(self, answers=None, clock=None, poll_seconds=0):
        self.answers = dict(POLL)
        self.answers.update(answers or {})
        self.calls = []
        self.stopped = []  # the walks on_line stopped, by OID
        self.clock = clock
        self.poll_seconds = poll_seconds

    def __call__(self, cmd, args, timeout, on_timeout=None):
        self.calls.append((cmd, list(args), timeout, on_timeout))
        last = args[-1]
        if last == OID_SYS_OBJECT_ID and self.clock is not None:
            self.clock.now += self.poll_seconds
        answer = self.answers[last]
        if callable(answer):
            return answer(cmd, args, timeout, on_timeout)
        if isinstance(answer, dict):
            return None, answer
        return answer, None

    def stream(self, cmd, args, timeout, on_line, on_timeout=None, budget=None):
        """_stream_snmp_cmd over the same answers: each line to on_line
        until it asks to stop."""
        return _streamed(self, cmd, args, timeout, on_line, on_timeout, self.stopped)

    def read_calls(self):
        return [c for c in self.calls if c[1][-1] not in POLL]


def _streamed(run, cmd, args, timeout, on_line, on_timeout, stopped):
    stdout, error = run(cmd, args, timeout, on_timeout)
    if error:
        return error
    for line in stdout.splitlines():
        if on_line(line):
            stopped.append(args[-1])
            break
    return None


def _stream_of(cli):
    """A _stream_snmp_cmd over a _run_snmp_cmd fake (FakeCLI or a plain
    function)."""
    if isinstance(cli, FakeCLI):
        return cli.stream

    def stream(cmd, args, timeout, on_line, on_timeout=None, budget=None):
        return _streamed(cli, cmd, args, timeout, on_line, on_timeout, [])

    return stream


def _target(reads=None, device_id="dev-1", **fields):
    target = {
        "device_id": device_id,
        "ip": "10.0.0.1",
        "version": "v2c",
        "community": "public",
        "interval": 60,
        "capabilities": ["system", "if_table"],
    }
    if reads is not None:
        target["reads"] = reads
    target.update(fields)
    return target


def _tick(targets, tick, cli, clock=None):
    patches = [
        patch.object(snmp, "_run_snmp_cmd", cli),
        patch.object(snmp, "_stream_snmp_cmd", _stream_of(cli)),
    ]
    if clock is not None:
        clock.now = tick
        patches.append(patch.object(snmp, "time", clock))
    for p in patches:
        p.start()
    try:
        return SNMPCollector(targets, tick).poll_all()["devices"]
    finally:
        for p in patches:
            p.stop()


def _reads(devices):
    assert len(devices) == 1
    return devices[0].get("reads")


# ================================================================
# Validation (design 2.1)
# ================================================================


def _error_of(entry):
    reads, errors = _parse_reads([dict(entry, id="x.y")])
    assert reads == []
    return errors["x.y"][1]


class TestParseReads:
    @pytest.mark.parametrize("raw", [None, {}, "reads", 3])
    def test_not_a_list_is_no_reads(self, raw):
        assert _parse_reads(raw) == ([], {})

    def test_entries_that_cannot_be_keyed_are_skipped(self):
        raw = [
            "x",
            None,
            {"get": ["1.3"]},
            {"id": 7, "get": ["1.3"]},
            {"id": "", "get": ["1.3"]},
            {"id": "a" * 65, "get": ["1.3"]},
            {"id": {"deep": []}, "get": ["1.3"]},
        ]
        assert _parse_reads(raw) == ([], {})

    def test_a_repeated_id_keeps_the_first(self):
        reads, errors = _parse_reads(
            [{"id": "a", "get": ["1.3"]}, {"id": "a", "walk": "1.3", "columns": [1]}]
        )
        assert [r.kind for r in reads] == ["get"]
        assert errors == {}
        reads, errors = _parse_reads(
            [{"id": "a", "get": "bad"}, {"id": "a", "get": ["1.3"]}]
        )
        assert reads == [] and list(errors) == ["a"]

    @pytest.mark.parametrize("read_id", ["Bad", "a..b", "a.", ".a", "a b", "a-b"])
    def test_a_bad_id_is_a_config_error_under_that_id(self, read_id):
        reads, errors = _parse_reads([{"id": read_id, "get": ["1.3"]}])
        assert reads == []
        assert errors[read_id][1].startswith("not a read id: ")

    def test_past_the_32nd_read_each_answers_a_config_error(self):
        raw = [{"id": "r{}".format(i), "get": ["1.3"]} for i in range(40)]
        reads, errors = _parse_reads(raw)
        assert len(reads) == MAX_READS
        assert sorted(errors) == sorted("r{}".format(i) for i in range(32, 40))
        assert errors["r32"] == (32, "more than 32 reads")

    def test_a_hostile_list_is_looked_at_up_to_its_256th_entry(self):
        raw = [{"id": "r{}".format(i), "get": ["1.3"]} for i in range(1000)]
        reads, errors = _parse_reads(raw)
        assert len(reads) + len(errors) == MAX_READS_SCANNED

    def test_get_defaults_and_definition(self):
        (read,), _ = _parse_reads(
            [
                {
                    "id": "a",
                    "get": ["1.3.6.1.2", "1.3.6.1.2", "1.3.6.1.4"],
                    "max_rows": "x",
                }
            ]
        )
        assert read.kind == "get" and read.position == 0
        assert read.oids == ("1.3.6.1.2", "1.3.6.1.4")  # asked once each
        assert read.every == DEFAULT_EVERY and read.hex is False
        assert read.definition == ("get", ("1.3.6.1.2", "1.3.6.1.4"), False)

    def test_walk_defaults_and_definition(self):
        (read,), _ = _parse_reads(
            [
                {
                    "id": "a",
                    "walk": "1.3.6",
                    "columns": [3, 2, 3],
                    "every": None,
                    "max_rows": None,
                    "hex": None,
                    "unknown": 1,
                }
            ]
        )
        assert read.columns == (3, 2)
        assert read.max_rows == DEFAULT_MAX_ROWS and read.every == DEFAULT_EVERY
        assert read.definition == ("walk", "1.3.6", (3, 2), DEFAULT_MAX_ROWS, False)

    def test_every_is_not_part_of_the_definition(self):
        (a,), _ = _parse_reads([dict(GET, every=300)])
        (b,), _ = _parse_reads([dict(GET, every=3600)])
        assert a.definition == b.definition and a.every != b.every

    @pytest.mark.parametrize(
        "value, clamped", [(-5, 0), (0, 0), (90000, 86400), (10**30, 86400)]
    )
    def test_every_is_clamped(self, value, clamped):
        (read,), _ = _parse_reads([dict(GET, every=value)])
        assert read.every == clamped

    @pytest.mark.parametrize(
        "value, clamped", [(0, 1), (-3, 1), (5000, 1000), (12, 12)]
    )
    def test_max_rows_is_clamped(self, value, clamped):
        (read,), _ = _parse_reads([dict(WALK, max_rows=value)])
        assert read.max_rows == clamped

    @pytest.mark.parametrize(
        "entry, message",
        [
            (
                {"get": ["1.3"], "walk": "1.3", "columns": [1]},
                "a read has exactly one of get and walk",
            ),
            ({"every": 3}, "a read has exactly one of get and walk"),
            ({"get": ["1.3"], "every": "300"}, "every is not an integer: '300'"),
            ({"get": ["1.3"], "every": True}, "every is not an integer: a bool"),
            ({"get": ["1.3"], "every": 3.5}, "every is not an integer: a float"),
            ({"get": ["1.3"], "hex": "yes"}, "hex is not a boolean: 'yes'"),
            ({"get": "1.3"}, "get is not a list of 1 to 20 OIDs"),
            ({"get": []}, "get is not a list of 1 to 20 OIDs"),
            ({"get": ["1.3"] * 21}, "get is not a list of 1 to 20 OIDs"),
            ({"get": [".1.3"]}, "not a numeric OID: '.1.3'"),
            ({"get": ["sysName.0"]}, "not a numeric OID: 'sysName.0'"),
            ({"get": ["1.08"]}, "not a numeric OID: '1.08'"),
            ({"get": [{"nested": [[]]}]}, "not a numeric OID: a dict"),
            (
                {"walk": ["1.3"], "columns": [1]},
                "walk is not a numeric table entry OID: a list",
            ),
            (
                {"walk": ".".join(["1"] * 128), "columns": [1]},
                "walk is not a numeric table entry OID: '" + ".".join(["1"] * 32),
            ),
            ({"walk": "1.3"}, "columns is not a list of 1 to 16 column numbers"),
            (
                {"walk": "1.3", "columns": []},
                "columns is not a list of 1 to 16 column numbers",
            ),
            (
                {"walk": "1.3", "columns": list(range(1, 18))},
                "columns is not a list of 1 to 16 column numbers",
            ),
            ({"walk": "1.3", "columns": [0]}, "not a column number: a int"),
            ({"walk": "1.3", "columns": [True]}, "not a column number: a bool"),
            ({"walk": "1.3", "columns": ["2"]}, "not a column number: '2'"),
            ({"walk": "1.3", "columns": [2**32]}, "not a column number: a int"),
            (
                {"walk": "1.3", "columns": [2], "max_rows": 2.0},
                "max_rows is not an integer: a float",
            ),
        ],
    )
    def test_a_read_that_cannot_run_is_a_config_error(self, entry, message):
        assert _error_of(entry).startswith(message)

    def test_each_limit_itself_is_accepted(self):
        reads, errors = _parse_reads(
            [
                {"id": "a" * 64, "get": ["1.{}".format(i) for i in range(20)]},
                {"id": "b", "get": [".".join(["1"] * 128)]},
                {
                    "id": "c",
                    "walk": ".".join(["1"] * 127),
                    "columns": list(range(1, 16)) + [2**32 - 1],
                },
            ]
        )
        assert errors == {}
        assert [read.id for read in reads] == ["a" * 64, "b", "c"]
        assert len(reads[0].oids) == 20 and reads[2].columns[-1] == 2**32 - 1

    def test_a_long_oid_is_quoted_bounded(self):
        error = _error_of({"get": ["x" * 5000]})
        assert error == "not a numeric OID: {!r}".format("x" * 64)


# ================================================================
# Commands and results (design 2.3, 2.4)
# ================================================================


def _run(read, answers, deadline=None, cli=None):
    """One read through _run_read, the deadline far unless given."""
    (parsed,), errors = _parse_reads([read])
    assert errors == {}
    cli = cli or FakeCLI(answers)
    collector = SNMPCollector([])
    base_args = collector._build_base_args(_target())[0]
    with patch.object(snmp, "_run_snmp_cmd", cli), patch.object(
        snmp, "_stream_snmp_cmd", cli.stream
    ):
        result = collector._run_read(
            base_args, parsed, deadline or time.monotonic() + 1000
        )
    return result, cli.calls


class TestGet:
    def test_values_keyed_by_the_oids_as_sent(self):
        read = {"id": "a", "get": ["1.3.6.1.2.1.33.1.2.1.0", "1.3.6.1.2.1.33.1.2.7.0"]}
        out = (
            ".1.3.6.1.2.1.33.1.2.1.0 = INTEGER: 2\n"
            ".1.3.6.1.2.1.33.1.2.7.0 = No Such Object available on this agent at this OID\n"
        )
        result, calls = _run(read, {"1.3.6.1.2.1.33.1.2.7.0": out})
        assert result == {
            "values": {"1.3.6.1.2.1.33.1.2.1.0": "2", "1.3.6.1.2.1.33.1.2.7.0": None}
        }
        cmd, args, timeout, on_timeout = calls[0]
        assert cmd == "snmpget" and timeout == SNMP_TIMEOUT + 5
        assert on_timeout is None
        assert args[-4:] == ["--", "10.0.0.1"] + read["get"]

    def test_an_oid_answered_twice_or_never_is_left_out(self):
        # Unquoted (a string printed with a DISPLAY-HINT): nothing tells the
        # forged continuation line from the answer.
        read = {"id": "a", "get": ["1.3.1.0", "1.3.2.0", "1.3.3.0"]}
        out = (
            ".1.3.1.0 = STRING: first\n"
            ".1.3.1.0 = STRING: forged\n"
            ".1.3.2.0 = INTEGER: 4\n"
        )
        result, _ = _run(read, {"1.3.3.0": out})
        assert result == {"values": {"1.3.2.0": "4"}}

    def test_a_quoted_strings_continuation_lines_are_not_answers(self):
        read = {"id": "a", "get": ["1.3.1.0", "1.3.2.0"]}
        out = (
            '.1.3.1.0 = STRING: "first \\"line\\\\\n'
            "second line\n"
            'last"\n'
            ".1.3.2.0 = INTEGER: 4\n"
        )
        result, _ = _run(read, {"1.3.2.0": out})
        assert result == {"values": {"1.3.1.0": 'first \\"line\\\\', "1.3.2.0": "4"}}

    def test_a_line_inside_a_string_that_reads_as_a_varbind_is_an_error(self):
        # Forged inside a quoted string, or a real answer after a hinted
        # value that opens a quote it never closes: nothing tells them
        # apart, so neither a forged nor a missing answer ships.
        read = {"id": "a", "get": ["1.3.1.0", "1.3.2.0"]}
        for out in (
            '.1.3.1.0 = STRING: "x\n.1.3.2.0 = STRING: \\"forged\\"\nlast"\n',
            '.1.3.1.0 = STRING: "uplink\n.1.3.2.0 = INTEGER: 4\n',
        ):
            result, _ = _run(read, {"1.3.2.0": out})
            assert result == {
                "error": {"type": "snmp_error", "message": snmp._AMBIGUOUS}
            }

    def test_a_hinted_value_with_a_closed_inner_quote_is_no_open_string(self):
        read = {"id": "a", "get": ["1.3.1.0", "1.3.2.0"]}
        out = '.1.3.1.0 = STRING: "DMZ" uplink\n.1.3.2.0 = INTEGER: 4\n'
        result, _ = _run(read, {"1.3.2.0": out})
        assert result == {"values": {"1.3.1.0": 'DMZ" uplink', "1.3.2.0": "4"}}

    def test_a_hex_string_net_snmp_broke_is_joined(self):
        read = {"id": "a", "get": ["1.3.1.0", "1.3.2.0"], "hex": True}
        out = (
            ".1.3.1.0 = Hex-STRING: 4C 69 6E 75 78 20 41 50 4E 41 53 20 34 2E 34 2E \n"
            "33 30 32 2B \n"
            ".1.3.2.0 = Hex-STRING: 40 \n"
        )
        result, _ = _run(read, {"1.3.2.0": out})
        assert result == {
            "values": {
                "1.3.1.0": "4C 69 6E 75 78 20 41 50 4E 41 53 20 34 2E 34 2E 33 30 32 2B",
                "1.3.2.0": "40",
            }
        }

    @pytest.mark.parametrize(
        "text, closes",
        [
            (r'"', True),
            (r'a"', True),
            (r'a\\"', True),  # an escaped backslash, then the quote
            (r"a\"", False),  # an escaped quote
            (r"a\\\"", False),
            ("a", False),
            ("", False),
        ],
    )
    def test_closes_quote(self, text, closes):
        assert _closes_quote(text) is closes

    def test_varbinds_edge_cases(self):
        out = (
            "garbage before any varbind\n"
            '.1.3.1.0 = STRING: ""\n'
            '.1.3.2.0 = STRING: "\n'
            "inside\n"
            '"\n'
            ".1.3.3.0 = Hex-STRING: 01 02 \n"
            "not hex\n"
            ".1.3.4.0 = Wrong Type (should be OCTET STRING): Hex-STRING: 0A\n"
            "0B\n"
            ".1.3.5.0 = INTEGER: 1\n"
            "41 42 \n"
        )
        assert _varbinds(out) == (
            [
                '.1.3.1.0 = STRING: ""',
                '.1.3.2.0 = STRING: "',
                ".1.3.3.0 = Hex-STRING: 01 02 ",
                ".1.3.4.0 = Wrong Type (should be OCTET STRING): Hex-STRING: 0A 0B",
                ".1.3.5.0 = INTEGER: 1",
            ],
            False,
        )

    def test_a_failed_get_is_its_error_redacted(self):
        error = {"type": "snmp_error", "message": "password=hunter2 " + "x" * 900}
        result, _ = _run({"id": "a", "get": ["1.3.1.0"]}, {"1.3.1.0": error})
        assert result["error"]["type"] == "snmp_error"
        assert "hunter2" not in result["error"]["message"]
        assert len(result["error"]["message"]) <= 500

    def test_hex_runs_the_command_with_ox_before_the_operands(self):
        _, calls = _run({"id": "a", "get": ["1.3.1.0"], "hex": True}, {"1.3.1.0": ""})
        args = calls[0][1]
        after = args.index("-Ox") - 1
        assert args[after:] == ["-Ih", "-Ox", "--", "10.0.0.1", "1.3.1.0"]

    def test_every_read_turns_display_hints_off(self):
        _, calls = _run({"id": "a", "get": ["1.3.1.0"]}, {"1.3.1.0": ""})
        assert calls[0][1][-4:] == ["-Ih", "--", "10.0.0.1", "1.3.1.0"]
        _, calls = _run(WALK, WALK_OUT)
        assert all(c[1][-4] == "-Ih" and "-Ox" not in c[1] for c in calls)

    def test_a_get_past_the_devices_budget_is_an_error(self):
        (read,), _ = _parse_reads([GET])
        collector = SNMPCollector([])
        base_args = collector._build_base_args(_target())[0]
        budget = {"left": len(GET_OUT) - 1}
        with patch.object(snmp, "_run_snmp_cmd", FakeCLI({GET["get"][0]: GET_OUT})):
            result = collector._run_read(
                base_args, read, time.monotonic() + 100, budget
            )
            assert result == {
                "error": {"type": "snmp_error", "message": snmp._OVER_BUDGET}
            }
            assert budget == {"left": 0}
            budget = {"left": len(GET_OUT)}
            assert "values" in collector._run_read(
                base_args, read, time.monotonic() + 100, budget
            )
            assert budget == {"left": 0}


class TestWalk:
    def test_the_first_column_fixes_the_rows(self):
        result, calls = _run(WALK, WALK_OUT)
        assert result == WALK_ROWS  # index 1.3 is in column 9 only
        assert [(c[0], c[1][-1], c[2]) for c in calls] == [
            ("snmpbulkwalk", "1.3.6.1.2.1.43.11.1.1.6", SNMP_TIMEOUT * 3 + 5),
            ("snmpbulkwalk", "1.3.6.1.2.1.43.11.1.1.9", SNMP_TIMEOUT * 3 + 5),
        ]

    def test_a_row_cap_keeps_the_first_rows_and_says_truncated(self):
        first = "1.3.6.1.2.1.43.11.1.1.6"
        cli = FakeCLI(
            dict(WALK_OUT, **{first: WALK_OUT[first] + "." + first + '.1.3 = ""\n'})
        )
        result, _ = _run(dict(WALK, max_rows=1), None, cli=cli)
        assert result == {
            "rows": {"1.1": {"6": "Black Toner", "9": "63"}},
            "truncated": True,
        }
        # The first column stops at its max_rows + 1st index (seen whole
        # once the next line starts), the next one past the last row kept.
        assert cli.stopped == [
            "1.3.6.1.2.1.43.11.1.1.6",
            "1.3.6.1.2.1.43.11.1.1.9",
        ]

    def test_exactly_max_rows_is_not_truncated(self):
        later = "1.3.6.1.2.1.43.11.1.1.9"
        cli = FakeCLI(
            dict(WALK_OUT, **{later: WALK_OUT[later] + "." + later + ".1.4 = 1\n"})
        )
        result, _ = _run(dict(WALK, max_rows=2), None, cli=cli)
        assert result == WALK_ROWS
        assert cli.stopped == ["1.3.6.1.2.1.43.11.1.1.9"]  # at index 1.3

    def test_rows_compare_as_numbers_not_text(self):
        cli = FakeCLI(
            {
                "1.3.6.1.2.1.43.11.1.1.6": (
                    ".1.3.6.1.2.1.43.11.1.1.6.2 = INTEGER: 1\n"
                    ".1.3.6.1.2.1.43.11.1.1.6.10 = INTEGER: 2\n"
                ),
                "1.3.6.1.2.1.43.11.1.1.9": (
                    ".1.3.6.1.2.1.43.11.1.1.9.2 = INTEGER: 3\n"
                    ".1.3.6.1.2.1.43.11.1.1.9.10 = INTEGER: 4\n"
                    ".1.3.6.1.2.1.43.11.1.1.9.11 = INTEGER: 5\n"
                    ".1.3.6.1.2.1.43.11.1.1.9.12 = INTEGER: 6\n"
                ),
            }
        )
        result, _ = _run(WALK, None, cli=cli)
        assert result == {
            "rows": {"2": {"6": "1", "9": "3"}, "10": {"6": "2", "9": "4"}},
            "truncated": False,
        }
        assert cli.stopped == ["1.3.6.1.2.1.43.11.1.1.9"]  # at 11, not at 10

    def test_the_row_past_max_rows_stops_the_walk_on_its_first_line(self):
        # A device that stalls after it: enough for a truncated table.
        cli = FakeCLI(WALK_OUT)
        result, _ = _run(dict(WALK, max_rows=1), None, cli=cli)
        assert result["truncated"] is True and list(result["rows"]) == ["1.1"]
        assert cli.stopped[0] == "1.3.6.1.2.1.43.11.1.1.6"

    def test_an_empty_first_column_stops_the_others_at_once(self):
        cli = FakeCLI(
            {
                "1.3.6.1.2.1.43.11.1.1.6": "",
                "1.3.6.1.2.1.43.11.1.1.9": WALK_OUT["1.3.6.1.2.1.43.11.1.1.9"],
            }
        )
        result, _ = _run(WALK, None, cli=cli)
        assert result == {"rows": {}, "truncated": False}
        assert cli.stopped == ["1.3.6.1.2.1.43.11.1.1.9"]

    def test_a_no_such_instance_cell_is_no_cell(self):
        answers = dict(WALK_OUT)
        answers["1.3.6.1.2.1.43.11.1.1.6"] += (
            ".1.3.6.1.2.1.43.11.1.1.6.1.3 = "
            "No Such Instance currently exists at this OID\n"
        )
        answers["1.3.6.1.2.1.43.11.1.1.9"] = (
            ".1.3.6.1.2.1.43.11.1.1.9.1.1 = "
            "No Such Instance currently exists at this OID\n"
            ".1.3.6.1.2.1.43.11.1.1.9.1.2 = INTEGER: -3\n"
        )
        result, _ = _run(WALK, answers)
        assert result == {
            "rows": {
                "1.1": {"6": "Black Toner"},
                "1.2": {"6": "Waste Toner", "9": "-3"},
            },
            "truncated": False,
        }

    def test_a_cut_walk_column_is_a_deadline_error(self):
        result, _ = _run(WALK, WALK_OUT, deadline=time.monotonic() - 1)
        assert result["error"]["type"] == "deadline"

    def test_no_such_object_on_the_subtree_is_an_empty_table(self):
        out = ".1.3.6.1.2.1.33.1.3.3.1.2 = No Such Object available on this agent at this OID\n"
        result, _ = _run(
            {"id": "a", "walk": "1.3.6.1.2.1.33.1.3.3.1", "columns": [2]},
            {"1.3.6.1.2.1.33.1.3.3.1.2": out},
        )
        assert result == {"rows": {}, "truncated": False}

    def test_a_timeout_mid_walk_is_an_error_never_a_short_table(self):
        answers = dict(WALK_OUT)
        answers["1.3.6.1.2.1.43.11.1.1.9"] = TIMEOUT
        result, _ = _run(WALK, answers)
        assert result == {"error": TIMEOUT}

    def test_a_cell_printed_twice_is_dropped_from_its_row(self):
        answers = dict(WALK_OUT)
        answers["1.3.6.1.2.1.43.11.1.1.9"] = (
            ".1.3.6.1.2.1.43.11.1.1.9.1.1 = STRING: x\n"
            ".1.3.6.1.2.1.43.11.1.1.9.1.1 = INTEGER: 1\n"
            ".1.3.6.1.2.1.43.11.1.1.9.1.2 = INTEGER: -3\n"
        )
        result, _ = _run(WALK, answers)
        assert result["rows"] == {
            "1.1": {"6": "Black Toner"},
            "1.2": {"6": "Waste Toner", "9": "-3"},
        }

    def test_cells_outside_the_column_or_with_no_index_are_ignored(self):
        out = (
            "garbage\n"
            ".1.3.6.9.1 = INTEGER: 1\n"
            ".1.3.6.2.1 = INTEGER: 1\n"
            ".1.3.6.2. = INTEGER: 1\n"
            ".1.3.6.2.1x = INTEGER: 1\n"
            ".1.3.6.2.4 bogus = INTEGER: 1\n"
            ".1.3.6.2.2 = No more variables left in this MIB View\n"
        )
        cli = FakeCLI({"1.3.6.2": out})
        with patch.object(snmp, "_stream_snmp_cmd", cli.stream):
            cells, repeated, stopped, error = _walk_column(
                [], "1.3.6.2", time.monotonic() + 100, lambda *_: False
            )
        assert cells == {"1": "1"} and repeated == set()
        assert stopped is False and error is None


class TestRunReadCmd:
    def test_no_time_left_runs_nothing(self):
        with patch.object(snmp, "_run_snmp_cmd") as cmd:
            stdout, error = _run_read_cmd("snmpget", [], 10, time.monotonic() - 1)
        assert stdout is None and error["type"] == "deadline"
        assert error["message"] == "Cut at the end of the 30s SNMP batch"
        cmd.assert_not_called()

    def test_a_timeout_past_the_deadline_is_clipped_to_it(self):
        with patch.object(snmp, "_run_snmp_cmd", return_value=("", None)) as cmd:
            _run_read_cmd("snmpget", ["a"], 10, time.monotonic() + 4)
        (cmd_name, args, timeout), kwargs = cmd.call_args
        assert 3 < timeout <= 4 + 1e-6  # (now + 4) - now is rounded
        assert kwargs["on_timeout"]["type"] == "deadline"

    def test_the_clipped_kill_is_a_deadline_error(self):
        with patch.object(
            snmp.subprocess,
            "run",
            side_effect=subprocess.TimeoutExpired("snmpget", 4),
        ):
            _, error = _run_read_cmd("snmpget", ["a"], 10, time.monotonic() + 4)
            _, natural = _run_read_cmd("snmpget", ["a"], 10, time.monotonic() + 40)
        assert error["type"] == "deadline"
        assert natural == {"type": "timeout", "message": "Command timed out after 10s"}


# ================================================================
# In the poll (design 2.2, 2.3, 2.5)
# ================================================================


class TestReadsInThePoll:
    def test_sys_object_id_is_read_with_the_system_oids(self):
        cli = FakeCLI()
        (device,) = _tick([_target()], 1000.0, cli)
        assert device["system"]["sys_object_id"] == ".1.3.6.1.4.1.8072.3.2.10"
        assert cli.calls[0][1][-4:] == [
            snmp.OID_SYS_NAME,
            snmp.OID_SYS_DESCR,
            snmp.OID_SYS_UPTIME,
            OID_SYS_OBJECT_ID,
        ]
        assert "reads" not in device  # an older server sends none

    def test_sys_object_id_is_absent_on_no_such(self):
        no_such = SYSTEM.replace(
            "OID: .1.3.6.1.4.1.8072.3.2.10",
            "No Such Object available on this agent at this OID",
        )
        (device,) = _tick([_target()], 1000.0, FakeCLI({OID_SYS_OBJECT_ID: no_such}))
        assert "sys_object_id" not in device["system"]

    @pytest.mark.parametrize(
        "real",
        [
            "OID: .1.3.6.1.4.1.8072.3.2.10",
            "No Such Object available on this agent at this OID",
        ],
    )
    def test_a_sys_object_id_printed_twice_is_absent(self, real):
        # A multi-line sysDescr carrying a line that reads as sysObjectID.
        forged = SYSTEM.replace(
            '.1.3.6.1.2.1.1.1.0 = STRING: "Linux APNAS"\n',
            '.1.3.6.1.2.1.1.1.0 = STRING: "Linux APNAS\n'
            '.1.3.6.1.2.1.1.2.0 = OID: .1.3.6.1.4.1.6574.1"\n',
        ).replace("OID: .1.3.6.1.4.1.8072.3.2.10", real)
        (device,) = _tick([_target()], 1000.0, FakeCLI({OID_SYS_OBJECT_ID: forged}))
        assert "sys_object_id" not in device["system"]

    def test_reads_ship_beside_system_and_interfaces_in_list_order(self):
        cli = FakeCLI(dict(WALK_OUT, **{GET["get"][0]: GET_OUT}))
        devices = _tick([_target([WALK, GET, {"id": "bad", "get": "x"}])], 1000.0, cli)
        reads = _reads(devices)
        assert list(reads) == ["printer.supplies", "ups.status", "bad"]
        assert reads["printer.supplies"] == WALK_ROWS
        assert reads["ups.status"] == {"values": {GET["get"][0]: "2"}}
        assert reads["bad"]["error"]["type"] == "config_error"
        assert devices[0]["interfaces"]

    def test_no_read_runs_after_a_failed_poll(self):
        cli = FakeCLI({snmp.IF_TABLE_PREFIX: TIMEOUT})
        (device,) = _tick([_target([GET])], 1000.0, cli)
        assert device == {"device_id": "dev-1", "error": TIMEOUT}
        assert cli.read_calls() == []

    def test_a_custom_oid_error_does_not_stop_the_reads(self):
        cli = FakeCLI({GET["get"][0]: GET_OUT, "1.3.9.0": TIMEOUT})
        target = _target([GET], custom_oids=[{"name": "x", "oid": "1.3.9.0"}])
        (device,) = _tick([target], 1000.0, cli)
        assert device["custom_metrics_error"] == TIMEOUT
        assert "ups.status" in device["reads"]

    def test_a_read_error_never_fails_the_device(self):
        cli = FakeCLI({GET["get"][0]: TIMEOUT})
        (device,) = _tick([_target([GET])], 1000.0, cli)
        assert device["reads"] == {"ups.status": {"error": TIMEOUT}}
        assert "error" not in device and device["interfaces"]

    def test_the_replay_never_carries_reads(self):
        cli = FakeCLI({GET["get"][0]: GET_OUT})
        target = _target([GET])
        (fresh,) = _tick([target], 1000.0, cli)
        (cached,) = _tick([target], 1030.0, cli)
        assert "reads" in fresh
        assert cached["cached"] is True and "reads" not in cached
        assert "reads" not in SNMPCollector._last_results["dev-1"]

    def test_a_late_answer_carries_no_reads(self):
        assert _late({"device_id": "d", "reads": {}, "system": {}}) == {
            "device_id": "d",
            "system": {},
        }

    def test_a_changed_read_list_does_not_repoll_the_device(self):
        cli = FakeCLI({GET["get"][0]: GET_OUT})
        _tick([_target([GET])], 1000.0, cli)
        (device,) = _tick([_target([dict(GET, every=0)])], 1030.0, cli)
        assert device["cached"] is True


class TestSchedule:
    def _due(self, reads, tick):
        cli = FakeCLI({GET["get"][0]: GET_OUT, **WALK_OUT, "1.3.1.0": GET_OUT})
        devices = _tick([_target(reads, interval=60)], tick, cli)
        return sorted((_reads(devices) or {}))

    def test_a_read_is_due_every_seconds_after_its_stamp(self):
        assert self._due([GET], 1000.0) == ["ups.status"]
        assert self._due([GET], 1240.0) == []
        assert self._due([GET], 1300.0) == ["ups.status"]

    def test_every_zero_is_every_poll(self):
        read = dict(GET, every=0)
        assert self._due([read], 1000.0) == ["ups.status"]
        assert self._due([read], 1060.0) == ["ups.status"]

    def test_a_changed_definition_is_due_at_once(self):
        self._due([GET], 1000.0)
        changed = dict(GET, get=["1.3.1.0"])
        assert self._due([changed], 1060.0) == ["ups.status"]

    def test_a_changed_every_keeps_the_schedule(self):
        self._due([GET], 1000.0)
        assert self._due([dict(GET, every=3600)], 1300.0) == []
        assert self._due([dict(GET, every=60)], 1360.0) == ["ups.status"]

    def test_a_read_no_longer_listed_is_forgotten(self):
        self._due([GET, WALK], 1000.0)
        self._due([WALK], 1060.0)
        assert set(SNMPCollector._read_state["dev-1"]) == {"printer.supplies"}

    def test_a_changed_target_resets_its_reads(self):
        self._due([GET], 1000.0)
        cli = FakeCLI({GET["get"][0]: GET_OUT})
        devices = _tick([_target([GET], community="other")], 1060.0, cli)
        assert list(_reads(devices)) == ["ups.status"]

    def test_a_removed_device_loses_its_schedule(self):
        self._due([GET], 1000.0)
        _tick([_target(device_id="dev-2")], 1060.0, FakeCLI())
        assert "dev-1" not in SNMPCollector._read_state

    def test_order_detect_first_then_oldest_attempt(self):
        reads, _ = _parse_reads(
            [
                {"id": "b", "get": ["1.3"]},
                {"id": "c", "get": ["1.3"]},
                {"id": "a", "get": ["1.3"]},
                {"id": "detect.2", "get": ["1.3"], "every": 0},
                {"id": "detect.1", "get": ["1.3"], "every": 0},
                {"id": "d", "get": ["1.3"]},
            ]
        )
        by_id = {r.id: r for r in reads}
        SNMPCollector._read_state["dev-1"] = {
            "b": (by_id["b"].definition, None, 50.0),  # cut: no stamp
            "c": (by_id["c"].definition, None, 10.0),
            "detect.2": (by_id["detect.2"].definition, 1.0, 99.0),
        }
        collector = SNMPCollector([], 1000.0)
        order = [r.id for r in collector._due_reads("dev-1", reads)]
        assert order == ["detect.2", "detect.1", "a", "d", "c", "b"]

    def test_a_detect_read_stamped_once_then_cut_goes_by_its_attempt(self):
        clock = _Clock()
        detect = {"id": "detect.slow", "get": ["1.3.9.0"], "every": 0}
        other = {"id": "a", "get": ["1.3.1.0"], "every": 0}
        answers = {"1.3.9.0": ".1.3.9.0 = INTEGER: 1\n", "1.3.1.0": GET_OUT}
        _tick([_target([detect, other])], 1000.0, FakeCLI(answers), clock)

        def killed(cmd, args, timeout, on_timeout):
            clock.now += timeout
            return None, on_timeout

        # The poll takes 22s: the detect read is cut at the deadline.
        cli = FakeCLI(dict(answers, **{"1.3.9.0": killed}), clock, poll_seconds=22)
        _tick([_target([detect, other])], 1060.0, cli, clock)
        assert SNMPCollector._read_state["dev-1"]["detect.slow"][1] is None
        collector = SNMPCollector([], 1120.0)
        (r1, r2), _ = _parse_reads([detect, other])
        assert [r.id for r in collector._due_reads("dev-1", [r1, r2])] == [
            "a",
            "detect.slow",
        ]

    def test_a_cut_detect_read_goes_by_its_attempt(self):
        reads, _ = _parse_reads(
            [
                {"id": "detect.slow", "get": ["1.3"], "every": 0},
                {"id": "a", "get": ["1.3"]},
                {"id": "b", "get": ["1.3"]},
            ]
        )
        by_id = {r.id: r for r in reads}
        SNMPCollector._read_state["dev-1"] = {
            "detect.slow": (by_id["detect.slow"].definition, None, 50.0),  # cut
            "b": (by_id["b"].definition, None, 10.0),
        }
        collector = SNMPCollector([], 1000.0)
        order = [r.id for r in collector._due_reads("dev-1", reads)]
        assert order == ["a", "b", "detect.slow"]


class TestBudget:
    def test_less_than_snmp_timeout_left_starts_no_read(self):
        clock = _Clock()
        cli = FakeCLI({GET["get"][0]: GET_OUT}, clock, poll_seconds=26)
        devices = _tick([_target([GET])], 1000.0, cli, clock)
        assert _reads(devices) == {
            "ups.status": {
                "error": {
                    "type": "deadline",
                    "message": "Not started: less than 5s left of the 30s SNMP batch",
                }
            }
        }
        assert cli.read_calls() == []
        assert SNMPCollector._read_state["dev-1"] == {}  # still due

    def test_a_read_cut_by_the_deadline_takes_an_attempt_but_no_stamp(self):
        clock = _Clock()

        def killed_at_the_deadline(cmd, args, timeout, on_timeout):
            clock.now += timeout
            return None, on_timeout

        cli = FakeCLI({GET["get"][0]: killed_at_the_deadline}, clock, poll_seconds=22)
        devices = _tick([_target([GET])], 1000.0, cli, clock)
        assert _reads(devices)["ups.status"]["error"] == {
            "type": "deadline",
            "message": "Cut at the end of the 30s SNMP batch",
        }
        assert cli.read_calls()[0][2] == pytest.approx(8.0)
        definition, stamp, attempt = SNMPCollector._read_state["dev-1"]["ups.status"]
        assert stamp is None and attempt == 1022.0
        # Due on the next poll, though `every` has not passed.
        clock2 = _Clock()
        cli2 = FakeCLI({GET["get"][0]: GET_OUT}, clock2)
        devices = _tick([_target([GET])], 1060.0, cli2, clock2)
        assert _reads(devices)["ups.status"] == {"values": {GET["get"][0]: "2"}}
        assert SNMPCollector._read_state["dev-1"]["ups.status"][1] == 1060.0

    def test_a_cut_read_loses_its_older_stamp(self):
        """Due on the next poll either way; without a stamp, _due_reads
        knows it was cut (a detect.* one goes by its attempt then)."""
        clock = _Clock()
        read = dict(GET, every=0)
        _tick([_target([read])], 1000.0, FakeCLI({GET["get"][0]: GET_OUT}), clock)

        def killed(cmd, args, timeout, on_timeout):
            return None, on_timeout

        cli = FakeCLI({GET["get"][0]: killed}, clock, poll_seconds=22)
        _tick([_target([read])], 1060.0, cli, clock)
        _, stamp, attempt = SNMPCollector._read_state["dev-1"]["ups.status"]
        assert stamp is None and attempt == 1082.0

    def test_a_long_read_leaves_the_next_unstarted_and_due(self):
        clock = _Clock()

        def slow(cmd, args, timeout, on_timeout):
            clock.now += 26  # 4s left: less than SNMP_TIMEOUT
            return GET_OUT, None

        cli = FakeCLI({GET["get"][0]: slow, "1.3.1.0": GET_OUT}, clock)
        second = {"id": "second", "get": ["1.3.1.0"]}
        devices = _tick([_target([GET, second])], 1000.0, cli, clock)
        reads = _reads(devices)
        assert reads["ups.status"] == {"values": {GET["get"][0]: "2"}}
        assert reads["second"]["error"]["type"] == "deadline"
        assert reads["second"]["error"]["message"].startswith("Not started")
        assert set(SNMPCollector._read_state["dev-1"]) == {"ups.status"}

    def test_a_walk_cut_between_columns_is_a_deadline_error(self):
        clock = _Clock()

        def first(cmd, args, timeout, on_timeout):
            clock.now += 30  # to the deadline exactly: within the grace
            return WALK_OUT["1.3.6.1.2.1.43.11.1.1.6"], None

        cli = FakeCLI(dict(WALK_OUT, **{"1.3.6.1.2.1.43.11.1.1.6": first}), clock)
        devices = _tick([_target([WALK])], 1000.0, cli, clock)
        assert _reads(devices)["printer.supplies"]["error"] == {
            "type": "deadline",
            "message": "Cut at the end of the 30s SNMP batch",
        }
        assert len(cli.read_calls()) == 1
        # Cut by the job itself, not abandoned: an attempt, no stamp.
        assert SNMPCollector._read_state["dev-1"]["printer.supplies"][1:] == (
            None,
            1000.0,
        )
        assert SNMPCollector._in_flight == {}


class _NoThreadForReads(ThreadPoolExecutor):
    def submit(self, fn, *args, **kwargs):
        if fn.__name__ == "_reads_accepted":
            raise RuntimeError("can't start new thread")
        return super().submit(fn, *args, **kwargs)


class TestReadsJob:
    def test_a_reads_job_that_cannot_start_answers_unknown_unstamped(self):
        cli = FakeCLI({GET["get"][0]: GET_OUT})
        with patch.object(snmp, "ThreadPoolExecutor", _NoThreadForReads):
            devices = _tick([_target([GET])], 1000.0, cli)
        assert _reads(devices)["ups.status"] == {
            "error": {
                "type": "unknown",
                "message": "Not started: can't start new thread",
            }
        }
        assert devices[0]["interfaces"]
        assert SNMPCollector._read_state["dev-1"] == {}

    def test_a_ticket_that_cannot_be_built_answers_unknown(self):
        real = _Ticket
        built = []

        def ticket():
            built.append(1)
            if len(built) > 1:
                raise MemoryError("no memory")
            return real()

        cli = FakeCLI({GET["get"][0]: GET_OUT})
        with patch.object(snmp, "_Ticket", ticket):
            devices = _tick([_target([GET])], 1000.0, cli)
        assert _reads(devices)["ups.status"]["error"]["message"] == (
            "Not started: no memory"
        )

    def test_a_refused_ticket_runs_nothing(self):
        ticket = _Ticket()
        ticket.decide(False)
        collector = SNMPCollector([])
        with patch.object(collector, "_run_reads") as run:
            assert collector._reads_accepted(_target(), ticket, [], 0, []) is None
        run.assert_not_called()

    def test_a_reads_job_that_raises_answers_unknown_unstamped(self):
        cli = FakeCLI()
        with patch.object(SNMPCollector, "_run_reads", side_effect=RuntimeError("bug")):
            devices = _tick([_target([GET])], 1000.0, cli)
        assert _reads(devices)["ups.status"] == {
            "error": {"type": "unknown", "message": "bug"}
        }
        assert SNMPCollector._read_state["dev-1"] == {}

    def test_a_reads_job_past_its_grace_is_kept_in_flight(self):
        release = threading.Event()

        second = {"id": "second", "get": ["1.3.1.0"]}

        def stuck(self, target, due, deadline, started):
            started.append(("ups.status", 1000.5))  # running, never ends
            release.wait(5)
            return []

        cli = FakeCLI()
        with patch.object(SNMPCollector, "_run_reads", stuck), patch.multiple(
            snmp, EXECUTOR_TIMEOUT=1, READS_GRACE=0, SNMP_TIMEOUT=0
        ):
            devices = _tick([_target([GET, second])], 1000.0, cli)
        try:
            reads = _reads(devices)
            assert reads["ups.status"]["error"] == {
                "type": "deadline",
                "message": "Cut at the end of the 1s SNMP batch",
            }
            assert reads["second"]["error"]["message"].startswith("Not started")
            # The started read goes behind the others next poll, as a cut
            # one; the one never started keeps its schedule.
            state = SNMPCollector._read_state["dev-1"]
            assert state["ups.status"][1:] == (None, 1000.5)
            assert "second" not in state
            assert devices[0]["interfaces"]
            job, key, started, stuck_flag = SNMPCollector._in_flight["dev-1"]
            assert key is None and started == 1000.0 and not stuck_flag
            # Not polled while it runs, never replayed meanwhile.
            assert _tick([_target([GET])], 1060.0, cli) == []
        finally:
            release.set()
        job.result(5)
        # Ended: dropped, and the device polled afresh.
        devices = _tick([_target([GET])], 1120.0, FakeCLI({GET["get"][0]: GET_OUT}))
        assert devices[0]["reads"]["ups.status"] == {"values": {GET["get"][0]: "2"}}
        assert SNMPCollector._in_flight == {}

    def test_reads_finishing_in_the_grace_are_read_beside_a_running_poll(self):
        """Another device's poll still running at the deadline ends the
        wait on polls; the reads job, whose commands the deadline kills, is
        still waited on for its grace."""
        slow_poll = threading.Event()

        def cli(cmd, args, timeout, on_timeout=None):
            if "10.0.0.2" in args:
                slow_poll.wait(5)
                return None, TIMEOUT  # ends its poll: no further command
            if args[-1] == GET["get"][0]:
                time.sleep(1.5)  # past the 1s deadline, within the grace
                return GET_OUT, None
            return POLL[args[-1]], None

        targets = [_target([GET]), _target(device_id="dev-2", ip="10.0.0.2")]
        try:
            with patch.multiple(
                snmp, EXECUTOR_TIMEOUT=1, READS_GRACE=3, SNMP_TIMEOUT=0
            ):
                devices = _tick(targets, 1000.0, cli)
        finally:
            slow_poll.set()
        assert devices[0]["reads"] == {"ups.status": {"values": {GET["get"][0]: "2"}}}
        assert devices[1]["error"]["message"].startswith("Executor timeout")
        assert list(SNMPCollector._in_flight) == ["dev-2"]
        SNMPCollector._in_flight["dev-2"][0].result(5)

    def test_reads_queue_behind_every_poll_of_the_tick(self):
        """One worker: the reads of the first device run only after the
        second device's poll."""
        order = []

        def record(cmd, args, timeout, on_timeout=None):
            order.append(args[-1] if args[-1] == GET["get"][0] else cmd)
            return POLL.get(args[-1], GET_OUT), None

        targets = [_target([GET]), _target([GET], device_id="dev-2", ip="10.0.0.2")]
        with patch.object(snmp, "MAX_WORKERS", 1):
            devices = _tick(targets, 1000.0, record)
        assert order == [
            "snmpget",
            "snmpbulkwalk",
            "snmpbulkwalk",
            "snmpget",
            "snmpbulkwalk",
            "snmpbulkwalk",
            GET["get"][0],
            GET["get"][0],
        ]
        assert [d["device_id"] for d in devices] == ["dev-1", "dev-2"]
        assert all("ups.status" in d["reads"] for d in devices)


class TestDiagnostics:
    def test_each_read_is_printed(self, capsys):
        _print_diagnostics(
            [
                {
                    "device_id": "dev-1",
                    "system": {"sys_name": "APNAS"},
                    "interfaces": [],
                    "reads": {
                        "ups.status": {"values": {"1.3": "2", "1.4": None}},
                        "host_resources.storage": {
                            "rows": {"1": {}},
                            "truncated": False,
                        },
                        "printer.supplies": {"rows": {}, "truncated": True},
                        "synology.disks": {"error": TIMEOUT},
                        "bad\nid": {
                            "error": {"type": "config_error", "message": "x\ny"}
                        },
                    },
                }
            ]
        )
        out = capsys.readouterr().out
        assert "    ups.status  2 values, 1 No Such\n" in out
        assert "    host_resources.storage  1 rows\n" in out
        assert "    printer.supplies  0 rows (truncated)\n" in out
        assert (
            "    synology.disks  TIMEOUT: Timeout: No Response from 10.0.0.1\n" in out
        )
        assert "    bad id  CONFIG_ERROR: x y\n" in out


def test_run_reads_logs_a_failed_read_at_debug():
    (read,), _ = _parse_reads([GET])
    with patch.object(
        snmp, "_run_snmp_cmd", FakeCLI({GET["get"][0]: TIMEOUT})
    ), patch.object(snmp, "log") as log:
        started = []
        outcomes = SNMPCollector([])._run_reads(
            _target(), [read], time.monotonic() + 100, started
        )
    assert [read_id for read_id, _ in started] == ["ups.status"]
    assert outcomes[0][1] == {"error": TIMEOUT}
    assert outcomes[0][2] == "done"
    assert log.call_args[0][1] == "debug"


def test_a_done_outcome_stamps_the_tick_and_keeps_the_attempt():
    """_reads_answered, for a read that ran to an answer: the due stamp is
    the tick start, the attempt time the read's own start."""
    (read,), _ = _parse_reads([GET])
    job = Future()
    job.set_result([(read, {"values": {}}, "done", 999.0)])
    answer = [{"device_id": "dev-1"}, {}]
    SNMPCollector([])._reads_answered(_target(), answer, [read], job, 1000.0)
    assert answer[1] == {"ups.status": (0, {"values": {}})}
    assert SNMPCollector._read_state["dev-1"]["ups.status"] == (
        read.definition,
        1000.0,
        999.0,
    )


# ================================================================
# A walk read as it prints (_stream_snmp_cmd), against a real process
# ================================================================


def _python(code):
    return sys.executable, ["-c", code]


class TestStreamSnmpCmd:
    def test_every_line_to_the_end(self):
        lines = []
        cmd, args = _python("print('a'); print('b\\u00e9'); print('c', end='')")
        assert _stream_snmp_cmd(cmd, args, 10, lambda line: lines.append(line)) is None
        assert lines == ["a", "b\u00e9", "c"]

    def test_a_stop_ends_the_command_there(self):
        lines = []
        cmd, args = _python(
            "import sys, time\n"
            "print('a'); print('b'); sys.stdout.flush(); time.sleep(30)"
        )
        started = time.monotonic()
        error = _stream_snmp_cmd(
            cmd, args, 20, lambda line: lines.append(line) or line == "a"
        )
        assert error is None and lines == ["a"]
        assert time.monotonic() - started < 10  # killed, not waited for

    def test_output_over_the_cap_is_an_error_never_a_short_answer(self):
        lines = []
        cmd, args = _python(
            "import sys, time\n"
            "print('1234'); print('5678'); sys.stdout.flush(); time.sleep(30)"
        )
        with patch.object(snmp, "READS_MAX_BYTES", 8):
            error = _stream_snmp_cmd(cmd, args, 20, lines.append)
        assert error == {"type": "snmp_error", "message": snmp._OVER_BUDGET}
        assert lines == ["1234"]  # not a byte read past the cap

    def test_a_timeout(self):
        cmd, args = _python("import time; time.sleep(30)")
        assert _stream_snmp_cmd(cmd, args, 0.5, lambda line: False) == {
            "type": "timeout",
            "message": "Command timed out after 0.5s",
        }
        clipped = {"type": "deadline", "message": "cut"}
        assert _stream_snmp_cmd(cmd, args, 0.5, lambda line: False, clipped) is clipped

    @pytest.mark.parametrize(
        "stderr, error_type",
        [
            ("Timeout: No Response from 10.0.0.1", "timeout"),
            ("snmpbulkwalk: Unknown user name", "auth_error"),
            ("snmpbulkwalk: Unknown Object Identifier", "snmp_error"),
        ],
    )
    def test_a_failed_command_is_classified_from_its_stderr(self, stderr, error_type):
        cmd, args = _python(
            "import sys; sys.stderr.write({!r}); sys.exit(1)".format(stderr)
        )
        assert _stream_snmp_cmd(cmd, args, 10, lambda line: False) == {
            "type": error_type,
            "message": stderr,
        }

    def test_stderr_is_drained_and_capped(self):
        cmd, args = _python(
            "import sys\n"
            "sys.stderr.write('x' * 300000); sys.stderr.flush(); sys.exit(2)"
        )
        error = _stream_snmp_cmd(cmd, args, 10, lambda line: False)
        assert error == {"type": "snmp_error", "message": "x" * 65536}

    @pytest.mark.parametrize("fails_at", [0, 1])
    def test_a_reader_thread_that_cannot_start_leaves_no_command(self, fails_at):
        started = []

        class Thread(threading.Thread):
            def start(self):
                if len(started) == fails_at:
                    raise RuntimeError("can't start new thread")
                started.append(self)
                super().start()

        procs = []
        real_popen = subprocess.Popen

        def popen(*args, **kwargs):
            procs.append(real_popen(*args, **kwargs))
            return procs[-1]

        cmd, args = _python("import time; print('a', flush=True); time.sleep(30)")
        with patch.object(snmp.threading, "Thread", Thread), patch.object(
            snmp.subprocess, "Popen", popen
        ):
            error = _stream_snmp_cmd(cmd, args, 20, lambda line: False)
        assert error == {"type": "unknown", "message": "can't start new thread"}
        assert procs[0].returncode is not None  # killed and waited for
        assert procs[0].stdout.closed and procs[0].stderr.closed
        assert all(not t.is_alive() for t in started)

    def test_what_a_command_prints_is_taken_off_the_budget(self):
        # Raw bytes: print() would write CRLF on Windows.
        cmd, args = _python("import sys; sys.stdout.buffer.write(b'1234\\n5678\\n')")
        budget = {"left": 100}
        assert _stream_snmp_cmd(cmd, args, 10, lambda line: False, None, budget) is None
        assert budget == {"left": 90}
        budget = {"left": 7}
        error = _stream_snmp_cmd(cmd, args, 10, lambda line: False, None, budget)
        assert error["message"] == snmp._OVER_BUDGET and budget == {"left": 0}

    def test_a_command_that_cannot_start_is_unknown(self):
        error = _stream_snmp_cmd("/nonexistent/snmpbulkwalk", [], 10, None)
        assert error["type"] == "unknown"

    def test_a_reader_that_raises_is_unknown(self):
        def boom(line):
            raise ValueError("bad line")

        cmd, args = _python("print('a')")
        assert _stream_snmp_cmd(cmd, args, 10, boom) == {
            "type": "unknown",
            "message": "bad line",
        }

    def test_the_command_runs_in_the_clean_env(self):
        lines = []
        cmd, args = _python("import os; print(os.environ.get('MARK'))")
        with patch.object(snmp, "get_clean_env", return_value={"MARK": "clean"}):
            _stream_snmp_cmd(cmd, args, 10, lines.append)
        assert lines == ["clean"]


# ================================================================
# Schedules of reads a job did not finish
# ================================================================


class TestUnfinishedReads:
    def test_a_cut_read_whose_definition_changed_loses_its_stamp(self):
        clock = _Clock()
        _tick([_target([GET])], 1000.0, FakeCLI({GET["get"][0]: GET_OUT}), clock)
        changed = dict(GET, get=["1.3.1.0"])

        def killed(cmd, args, timeout, on_timeout):
            return None, on_timeout

        _tick(
            [_target([changed])],
            1060.0,
            FakeCLI({"1.3.1.0": killed}, clock, poll_seconds=22),
            clock,
        )
        definition, stamp, attempt = SNMPCollector._read_state["dev-1"]["ups.status"]
        assert definition[1] == ("1.3.1.0",)
        assert stamp is None and attempt == 1082.0
        # So due on the next poll, though `every` has not passed since 1000.
        cli = FakeCLI({"1.3.1.0": ".1.3.1.0 = INTEGER: 2\n"}, clock)
        devices = _tick([_target([changed])], 1120.0, cli, clock)
        assert _reads(devices)["ups.status"] == {"values": {"1.3.1.0": "2"}}

    @pytest.mark.parametrize("same_definition", [True, False])
    def test_an_abandoned_read_takes_its_attempt_and_no_stamp(self, same_definition):
        read = dict(GET, every=0)
        (parsed,), _ = _parse_reads([read])
        definition = parsed.definition if same_definition else ("get", ("1.3",), False)
        SNMPCollector._read_state["dev-1"] = {"ups.status": (definition, 900.0, 900.0)}
        release = threading.Event()

        def stuck(self, target, due, deadline, started):
            started.append(("ups.status", 1000.5))
            release.wait(5)
            return []

        with patch.object(SNMPCollector, "_run_reads", stuck), patch.multiple(
            snmp, EXECUTOR_TIMEOUT=1, READS_GRACE=0, SNMP_TIMEOUT=0
        ):
            _tick([_target([read])], 1000.0, FakeCLI())
        release.set()
        SNMPCollector._in_flight["dev-1"][0].result(5)
        assert SNMPCollector._read_state["dev-1"]["ups.status"] == (
            parsed.definition,
            None,
            1000.5,
        )

    def test_an_abandoned_reads_job_past_the_limit_is_reported_stuck(self):
        release = threading.Event()

        def stuck(self, target, due, deadline, started):
            release.wait(5)
            return []

        try:
            with patch.object(SNMPCollector, "_run_reads", stuck), patch.multiple(
                snmp, EXECUTOR_TIMEOUT=1, READS_GRACE=0, SNMP_TIMEOUT=0
            ):
                _tick([_target([GET])], 1000.0, FakeCLI())
            cli = FakeCLI()
            (device,) = _tick([_target([GET])], 1000.0 + snmp.IN_FLIGHT_LIMIT, cli)
            assert device["error"]["message"] == "SNMP poll still running after 180s"
            assert cli.calls == []  # never a command beside the stuck one
        finally:
            release.set()
        SNMPCollector._in_flight["dev-1"][0].result(5)
        # Ended: its answer dropped, the device polled afresh.
        devices = _tick([_target([GET])], 1240.0, FakeCLI({GET["get"][0]: GET_OUT}))
        assert devices[0]["reads"]["ups.status"] == {"values": {GET["get"][0]: "2"}}

    def test_a_reads_job_still_queued_at_the_end_is_cancelled(self):
        """One worker, held by another device's poll past the deadline and
        the grace: the queued reads job never runs, holds nothing, and its
        reads keep their schedule."""
        slow_poll = threading.Event()
        ran = []

        def cli(cmd, args, timeout, on_timeout=None):
            if "10.0.0.2" in args:
                slow_poll.wait(5)
                return None, TIMEOUT
            if args[-1] == GET["get"][0]:
                ran.append(args)
            return POLL.get(args[-1], GET_OUT), None

        targets = [_target([GET]), _target(device_id="dev-2", ip="10.0.0.2")]
        try:
            with patch.multiple(
                snmp, EXECUTOR_TIMEOUT=1, READS_GRACE=0.2, SNMP_TIMEOUT=0, MAX_WORKERS=1
            ):
                devices = _tick(targets, 1000.0, cli)
        finally:
            slow_poll.set()
        SNMPCollector._in_flight["dev-2"][0].result(5)
        assert devices[0]["reads"]["ups.status"]["error"]["message"].startswith(
            "Not started"
        )
        assert ran == []
        assert list(SNMPCollector._in_flight) == ["dev-2"]
        assert SNMPCollector._read_state["dev-1"] == {}


class TestAmbiguousWalk:
    def test_a_hinted_value_that_opens_a_quote_fails_the_walk(self):
        """`"uplink` printed with a DISPLAY-HINT: the rows after it would
        read as its continuation, so the walk is an error, never a short
        table."""
        cli = FakeCLI(
            {
                "1.3.6.1.2.1.43.11.1.1.6": (
                    '.1.3.6.1.2.1.43.11.1.1.6.1 = STRING: "uplink\n'
                    ".1.3.6.1.2.1.43.11.1.1.6.2 = STRING: server rack 4\n"
                    ".1.3.6.1.2.1.43.11.1.1.6.3 = STRING: printer\n"
                ),
            }
        )
        result, _ = _run(WALK, None, cli=cli)
        assert result == {"error": {"type": "snmp_error", "message": snmp._AMBIGUOUS}}

    def test_an_ambiguous_column_fails_even_once_stopped(self):
        cli = FakeCLI(
            {
                "1.3.6.1.2.1.43.11.1.1.6": (
                    '.1.3.6.1.2.1.43.11.1.1.6.1 = STRING: "x\n'
                    ".1.3.6.1.2.1.43.11.1.1.6.2 = INTEGER: 1\n"
                    'y"\n'
                    ".1.3.6.1.2.1.43.11.1.1.6.3 = INTEGER: 1\n"
                    ".1.3.6.1.2.1.43.11.1.1.6.4 = INTEGER: 1\n"
                ),
            }
        )
        result, _ = _run(dict(WALK, max_rows=1), None, cli=cli)
        assert cli.stopped == ["1.3.6.1.2.1.43.11.1.1.6"]
        assert result == {"error": {"type": "snmp_error", "message": snmp._AMBIGUOUS}}

    def test_an_ambiguous_line_ends_the_walk_there(self):
        cli = FakeCLI(
            {
                "1.3.6.1.2.1.43.11.1.1.6": (
                    '.1.3.6.1.2.1.43.11.1.1.6.1 = STRING: "x\n'
                    ".1.3.6.1.2.1.43.11.1.1.6.2 = INTEGER: 1\n"
                    ".1.3.6.1.2.1.43.11.1.1.6.3 = INTEGER: 1\n"
                ),
            }
        )
        result, _ = _run(WALK, None, cli=cli)
        assert cli.stopped == ["1.3.6.1.2.1.43.11.1.1.6"]
        assert result["error"]["message"] == snmp._AMBIGUOUS

    def test_text_inside_a_string_is_no_varbind_without_its_dot(self):
        # -On prints every OID with its leading dot: `1 = on` in a vendor's
        # multi-line text is text.
        out = '.1.1 = STRING: "opts\n1 = on\n2.1 = off"\n.1.2 = INTEGER: 4\n'
        assert _varbinds(out) == (['.1.1 = STRING: "opts', ".1.2 = INTEGER: 4"], False)

    def test_a_hinted_value_with_a_closed_inner_quote_keeps_every_row(self):
        cli = FakeCLI(
            {
                "1.3.6.1.2.1.43.11.1.1.6": (
                    '.1.3.6.1.2.1.43.11.1.1.6.1 = STRING: "DMZ" uplink\n'
                    ".1.3.6.1.2.1.43.11.1.1.6.2 = STRING: server rack 4\n"
                ),
                "1.3.6.1.2.1.43.11.1.1.9": "",
            }
        )
        result, _ = _run(WALK, None, cli=cli)
        # The leading quote goes in _parse_snmp_line (its strip, as on main).
        assert result == {
            "rows": {"1": {"6": 'DMZ" uplink'}, "2": {"6": "server rack 4"}},
            "truncated": False,
        }
