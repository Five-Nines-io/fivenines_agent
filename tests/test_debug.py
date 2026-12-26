"""Tests for the @debug timing decorator / context manager.

Outside dry-run the decorator is a pass-through and logs nothing; under
dry-run (DRY_RUN=true or --dry-run) it times each call and prints the result
at debug level, which dry-run always enables. The clock is replaced with a
scripted one so the printed millisecond figure is exact.
"""

import io
import re
import sys
import threading
from types import SimpleNamespace

import pytest

import fivenines_agent.debug as debug_module
from fivenines_agent import cli
from fivenines_agent.debug import debug


@pytest.fixture
def dry_run_mode(monkeypatch):
    monkeypatch.setenv("DRY_RUN", "true")


@pytest.fixture
def clock(monkeypatch):
    """Scripted monotonic clock for the debug module only (the time module
    itself is left alone, so nothing else in the process sees it)."""

    def install(*readings):
        ticks = iter(readings)
        monkeypatch.setattr(
            debug_module, "time", SimpleNamespace(monotonic=lambda: next(ticks))
        )

    return install


LINE = re.compile(r"^\[DEBUG\]\[thread#\d+\] (?P<message>.*)$")


def _messages(capsys):
    lines = capsys.readouterr().out.splitlines()
    messages = []
    for line in lines:
        match = LINE.match(line)
        assert match, f"unexpected output line: {line!r}"
        messages.append(match.group("message"))
    return messages


# --- decorator ---------------------------------------------------------------


def test_decorator_outside_dry_run_is_a_silent_pass_through(capsys):
    @debug("probe")
    def probe(a, b=0):
        return a + b

    assert probe(2, b=3) == 5
    assert capsys.readouterr().out == ""


def test_decorator_preserves_the_wrapped_function_metadata():
    @debug("probe")
    def probe():
        """Docstring."""

    assert probe.__name__ == "probe"
    assert probe.__doc__ == "Docstring."


def test_decorator_dry_run_logs_name_duration_and_result(dry_run_mode, clock, capsys):
    clock(10.0, 10.25)

    @debug("memory")
    def collect():
        return {"total": 1}

    assert collect() == {"total": 1}
    assert _messages(capsys) == ["memory (250 ms): {'total': 1}"]


def test_decorator_dry_run_single_argument_is_not_logged(dry_run_mode, clock, capsys):
    """args[0] is `self` for a method, so a lone argument is never printed."""
    clock(0.0, 0.004)

    @debug("one_arg")
    def collect(value):
        return None

    assert collect("first") is None
    assert _messages(capsys) == ["one_arg (4 ms): None"]


def test_decorator_dry_run_logs_arguments_after_the_first(dry_run_mode, clock, capsys):
    clock(1.0, 1.5)

    class Collector:
        @debug("collector.read")
        def read(self, host, port):
            return [host, port]

    assert Collector().read("db", 5432) == ["db", 5432]
    assert _messages(capsys) == ["collector.read - ('db', 5432) (500 ms): ['db', 5432]"]


def test_decorator_dry_run_via_parsed_args(clock, monkeypatch, capsys):
    """--dry-run on the command line enables it as well as DRY_RUN=true."""
    monkeypatch.setattr(cli, "_args", SimpleNamespace(dry_run=True))
    clock(0.0, 0.0)

    @debug("cli_flag")
    def collect():
        return 7

    assert collect() == 7
    assert _messages(capsys) == ["cli_flag (0 ms): 7"]


def test_decorator_dry_run_exception_propagates_without_a_log_line(
    dry_run_mode, clock, capsys
):
    clock(0.0, 1.0)

    @debug("boom")
    def collect():
        raise ValueError("bad read")

    with pytest.raises(ValueError, match="bad read"):
        collect()
    assert capsys.readouterr().out == ""


# --- context manager -----------------------------------------------------------


def test_context_manager_outside_dry_run_logs_nothing(capsys):
    with debug("block") as d:
        d.result = "ignored"
    assert capsys.readouterr().out == ""


def test_context_manager_dry_run_logs_the_result_attribute(dry_run_mode, clock, capsys):
    clock(5.0, 5.012)
    with debug("json_serialize") as d:
        d.result = "42 bytes"
    assert _messages(capsys) == ["json_serialize (12 ms): '42 bytes'"]


def test_context_manager_dry_run_without_result_logs_none(dry_run_mode, clock, capsys):
    clock(0.0, 0.1)
    with debug("no_result"):
        pass
    assert _messages(capsys) == ["no_result (100 ms): None"]


def test_context_manager_dry_run_does_not_swallow_exceptions(
    dry_run_mode, clock, capsys
):
    clock(0.0, 0.002)
    with pytest.raises(RuntimeError, match="gzip failed"):
        with debug("gzip_compress"):
            raise RuntimeError("gzip failed")
    # The timing line is still written on the way out.
    assert _messages(capsys) == ["gzip_compress (2 ms): None"]


# --- log() on a stdout that cannot encode the line (#273) ---


def _strict_cp1252_stdout(monkeypatch):
    """Make sys.stdout what a Windows service's is when start() did not run:
    the ANSI code page with errors="strict" (WinSW redirects it to the log
    file). Return a reader of the bytes written. Called from the test body:
    pytest re-installs its own capture stream after fixture setup."""
    monkeypatch.delenv("LOG_LEVEL", raising=False)
    stream = io.TextIOWrapper(
        io.BytesIO(), encoding="cp1252", errors="strict", newline="\n"
    )
    monkeypatch.setattr(sys, "stdout", stream)

    def written():
        stream.flush()
        return stream.buffer.getvalue()

    return written


# Value: protects=a log line quoting a localized OS error never raises, so the
# except block logging it (the synchronizer's retry loop, Agent.run's last
# handler) completes and its thread lives on; fails_when=log() prints the line
# as is to a strict stdout and lets UnicodeEncodeError out, or swallows the
# line instead of writing it escaped, or the escape skips the telemetry
# capture; why_new=no test fed log() a stream that cannot encode its line;
# seam=none; no_claim=what start() does to the real stdout (test_main_entry).
def test_log_escapes_a_line_its_strict_stdout_cannot_encode(monkeypatch):
    written = _strict_cp1252_stdout(monkeypatch)
    message = "Synchronizer Error: [WinError 10060] \u63a5\u7d9a caf\u00e9"
    debug_module.start_log_capture()
    try:
        debug_module.log(message, "error")
    finally:
        captured = debug_module.stop_log_capture()

    # The whole line is escaped to ASCII, the e-acute cp1252 has included.
    assert re.fullmatch(
        rb"\[ERROR\]\[thread#\d+\] Synchronizer Error: \[WinError 10060\] "
        rb"\\u63a5\\u7d9a caf\\xe9\n",
        written(),
    )
    # Telemetry keeps the message as logged.
    assert captured == [message]


def test_log_writes_a_line_its_stdout_can_encode_unchanged(monkeypatch):
    written = _strict_cp1252_stdout(monkeypatch)

    debug_module.log("caf\u00e9", "error")

    assert re.fullmatch(rb"\[ERROR\]\[thread#\d+\] caf\xe9\n", written())


class _FailingStdout:
    """A stdout whose every write fails like a full disk (ENOSPC on OpenRC's
    log file) or a closed pipe; with unencodable=True it first refuses what
    a cp1252 stream cannot encode, as a Windows service's stdout does."""

    errors = "strict"

    def __init__(self, unencodable=False):
        self.unencodable = unencodable
        self.attempts = []

    def write(self, text):
        self.attempts.append(text)
        if self.unencodable:
            text.encode("cp1252")
        raise OSError(28, "No space left on device")

    def flush(self):
        pass


# Value: protects=log() never raises, whatever print() raises, so a line
# logged in an except block can no longer end the synchronizer thread or skip
# _cleanup (adversarial review: ENOSPC on OpenRC's output_log, EPIPE);
# fails_when=log() catches only UnicodeEncodeError, or its ASCII retry is
# left unguarded, or the dropped line also skips the telemetry capture;
# why_new=the strict-stdout tests only raise UnicodeEncodeError; seam=none;
# no_claim=what a real full disk does to buffered output at exit.
@pytest.mark.parametrize("unencodable", [False, True], ids=["oserror", "retry_oserror"])
def test_log_drops_a_line_its_stdout_cannot_write(monkeypatch, unencodable):
    monkeypatch.delenv("LOG_LEVEL", raising=False)
    stream = _FailingStdout(unencodable=unencodable)
    monkeypatch.setattr(sys, "stdout", stream)
    debug_module.start_log_capture()
    try:
        debug_module.log("Synchronizer Error: \u63a5\u7d9a", "error")
    finally:
        captured = debug_module.stop_log_capture()

    # The ASCII retry happens only after an encoding failure.
    assert len(stream.attempts) == (2 if unencodable else 1)
    assert captured == ["Synchronizer Error: \u63a5\u7d9a"]


# --- the LOG_LEVEL the operator wrote (#239) ---


@pytest.fixture
def no_level_reported(monkeypatch):
    monkeypatch.setattr(debug_module, "_reported_unknown_level", None)


def _lines(capsys):
    return capsys.readouterr().out.splitlines()


# Value: protects=LOG_LEVEL in another case or Python's spelling still sets
# the threshold; fails_when=log() indexes LOG_LEVELS with the raw value and
# raises KeyError on `DEBUG`, `Error ` or `warning`; why_new=nothing set
# LOG_LEVEL to anything but a lowercase key; seam=none; no_claim=none.
@pytest.mark.parametrize(
    "configured, shown, hidden",
    [
        ("DEBUG", "debug", None),
        (" Error\n", "error", "warn"),
        ("WARNING", "warn", "info"),
        ("warn", "warn", "info"),
    ],
)
def test_log_level_is_read_whatever_its_case(
    monkeypatch, capsys, no_level_reported, configured, shown, hidden
):
    monkeypatch.setenv("LOG_LEVEL", configured)
    debug_module.log("shown", shown)
    if hidden:
        debug_module.log("hidden", hidden)
    lines = _lines(capsys)
    assert len(lines) == 1 and lines[0].endswith("] shown")
    assert debug_module._reported_unknown_level is None
    assert debug_module.debug_enabled() is (shown == "debug")


# Value: protects=an unknown LOG_LEVEL never makes log() raise -- the calls in
# except blocks included, where a KeyError ended the thread -- logs at the
# default level, and says so once per value (not once per line); fails_when=
# log() raises, the fallback hides errors or shows debug lines, the notice
# repeats on every call or is never written again for a new value, or it
# quotes the value raw (a newline in it would forge a line); why_new=no test
# set an unknown level; seam=none; no_claim=none.
def test_an_unknown_log_level_logs_at_info_and_says_so_once(
    monkeypatch, capsys, no_level_reported
):
    monkeypatch.setenv("LOG_LEVEL", "verbose\n[ERROR] forged \u00e9")
    debug_module.log("an error", "error")
    debug_module.log("an info", "info")
    debug_module.log("a debug line", "debug")
    assert debug_module.debug_enabled() is False
    lines = _lines(capsys)
    assert len(lines) == 3
    assert re.fullmatch(
        r"\[ERROR\]\[thread#\d+\] LOG_LEVEL 'verbose\\n\[ERROR\] forged \\xe9' "
        r"is not one of debug, info, warn, error, critical; logging at info",
        lines[0],
    )
    assert lines[1].endswith("] an error") and lines[2].endswith("] an info")

    monkeypatch.setenv("LOG_LEVEL", "x" * 100)
    debug_module.log("again", "info")
    lines = _lines(capsys)
    assert len(lines) == 2
    assert f"LOG_LEVEL '{'x' * 64}' is not one of" in lines[0]


# Value: protects=a lock other threads wait for is never held by a stdout nobody
# reads; fails_when=a line is written while it is held, is lost, or another
# thread's is kept back; why_new=the update request is set under the config's lock
# (#443), and both say what they did; seam=stdout is the test's; no_claim=a line
# written before the lock is taken, or by another thread that holds it.
@pytest.mark.parametrize("raises", [False, True])
def test_lines_logged_under_a_lock_come_once_it_is_free(monkeypatch, raises):
    lock, written = threading.Lock(), []

    class Stdout(io.StringIO):
        def write(self, text):
            written.append((text.rpartition("] ")[2].strip(), lock.locked()))
            return len(text)

    monkeypatch.setattr(sys, "stdout", Stdout())

    def under_it():
        with debug_module.lines_after(lock):
            debug_module.log("first")
            debug_module.log("second", "error")
            other = threading.Thread(target=debug_module.log, args=("another's",))
            other.start()
            other.join(20)
            if raises:
                raise KeyError

    if raises:
        with pytest.raises(KeyError):
            under_it()
    else:
        under_it()
    debug_module.log("after")
    lines = [line for line in written if line[0]]
    assert lines == [
        ("another's", True),
        ("first", False),
        ("second", False),
        ("after", False),
    ]


def test_lines_kept_in_a_block_inside_another_wait_for_the_outer_one(capsys):
    lock = threading.Lock()
    with debug_module.lines_later():
        with debug_module.lines_after(lock):
            debug_module.log("inner")
        debug_module.log("outer")
        assert not lock.locked() and capsys.readouterr().out == ""
    lines = capsys.readouterr().out.splitlines()
    assert [line.rpartition("] ")[2] for line in lines] == ["inner", "outer"]
