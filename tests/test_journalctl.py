"""Programs of ours in place of journalctl, which are run and killed."""

import signal
import time

import pytest

from fivenines_agent import journalctl
from fivenines_agent.journalctl import Journalctl, OutOfTime, Unread


@pytest.fixture
def journal():
    return Journalctl()


@pytest.fixture
def lines(journal):
    def read(deadline=5, *args):
        return list(journal.lines(args, time.monotonic() + deadline))

    return read


@pytest.fixture
def children(monkeypatch):
    """The programs that were started."""
    started = []
    real = journalctl.subprocess.Popen
    monkeypatch.setattr(
        journalctl.subprocess,
        "Popen",
        lambda *a, **k: started.append(real(*a, **k)) or started[-1],
    )
    return started


def test_the_lines_of_a_program(program, lines):
    program('echo "$LC_ALL $*"; printf "two\\nthree"')
    asked = b"C --no-pager -q -o json -p 4"
    # A last line without its end was cut.
    assert lines(5, "-p", "4") == [asked, b"two"]


def test_a_line_too_long_is_left_out(program, monkeypatch, lines):
    monkeypatch.setattr(journalctl, "PIECE_BYTES", 16)
    monkeypatch.setattr(journalctl, "LINE_MAX_BYTES", 40)
    program("echo one; printf '%0100d\\n' 7; echo two")
    assert [line for line in lines() if line] == [b"one", b"two"]


def test_a_program_that_fails(program, monkeypatch, tmp_path, lines):
    program("echo one; exit 3")
    with pytest.raises(Unread, match="^journalctl ended with 3$"):
        lines()
    monkeypatch.setenv("PATH", str(tmp_path / "nothing"))
    with pytest.raises(Unread, match="^journalctl: FileNotFoundError$"):
        lines()


@pytest.mark.parametrize(
    "text",
    ["exec sleep 60", "while :; do echo line; done", "exec >&-; exec sleep 60"],
    ids=["silent", "endless", "its output closed"],
)
def test_a_program_that_does_not_end(
    program, monkeypatch, text, children, journal, lines
):
    monkeypatch.setattr(journalctl, "KILL_WAIT", 0.3)
    program(text)
    before = time.monotonic()
    with pytest.raises(OutOfTime):
        lines(0.3)
    assert time.monotonic() - before < 3
    assert children[0].returncode is not None and journal._stuck is None
    assert children[0].stdout.closed


def test_the_time_of_the_reader_counts(program, journal):
    """Though all the lines came at once."""
    program("printf 'line\\n%.0s' $(seq 200)")
    read = []
    with pytest.raises(OutOfTime):
        for line in journal.lines([], time.monotonic() + 0.3):
            read.append(line)
            time.sleep(0.02)
    assert len(read) < 50


def test_one_that_is_left_kills_it(program, children, journal):
    """Though it writes nothing more, and waits."""
    program("echo line; exec sleep 60")
    reader = journal.lines([], time.monotonic() + 5)
    assert next(reader) == b"line"
    reader.close()
    assert children[0].returncode == -signal.SIGKILL and journal._stuck is None


def test_none_is_started_beside_one_that_the_kernel_holds(
    program, monkeypatch, journal, lines
):
    program("exec sleep 60")
    monkeypatch.setattr(journalctl, "KILL_WAIT", 0.05)
    real = journalctl.subprocess.Popen.kill
    monkeypatch.setattr(journalctl.subprocess.Popen, "kill", lambda child: None)
    with pytest.raises(OutOfTime):
        lines(0.05)
    held = journal._stuck
    with pytest.raises(Unread, match="an earlier journalctl does not end"):
        lines()
    real(held)
    held.wait(5)
    program("echo one")
    assert lines() == [b"one"] and journal._stuck is None
