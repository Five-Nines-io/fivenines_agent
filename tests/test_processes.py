"""Tests for the processes collector.

The collector wraps psutil.process_iter() but explicitly filters out
PID 0 - on Windows that's the 'System Idle Process' pseudo-entry which
otherwise dominates 'Top CPU' rankings with ~(cpu_count * 100)% values.
"""

import sys
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import psutil
import pytest
from psutil._common import memoize_when_activated

from fivenines_agent.processes import processes


by_uid = pytest.mark.skipif(sys.platform == "win32", reason="no uid on Windows")
KEYS = {
    "pid",
    "ppid",
    "name",
    "username",
    "memory_percent",
    "cpu_percent",
    "cpu_times",
    "num_threads",
    "status",
}


def _fake_proc(pid, name, cpu_percent=1.0):
    proc = MagicMock()
    proc.pid = pid
    proc.as_dict.return_value = {
        "pid": pid,
        "ppid": 0,
        "name": name,
        "username": "test",
        "uids": None,
        "memory_percent": 0.0,
        "cpu_percent": cpu_percent,
        "cpu_times": None,
        "num_threads": 1,
        "status": "running",
    }
    return proc


def test_filters_pid_zero():
    """PID 0 ('System Idle Process' on Windows) must not appear in the payload."""
    fake_procs = [
        _fake_proc(0, "System Idle Process", cpu_percent=400.0),
        _fake_proc(4, "System", cpu_percent=1.0),
        _fake_proc(1234, "fivenines-agent.exe", cpu_percent=10.0),
    ]
    with patch("fivenines_agent.processes.psutil.process_iter",
               return_value=iter(fake_procs)):
        result = processes()
    pids = [p["pid"] for p in result]
    assert 0 not in pids, "PID 0 leaked into the processes payload"
    # Other kernel/system processes (PID 4 = 'System') are kept - they're
    # real processes that can legitimately consume CPU during I/O.
    assert 4 in pids
    assert 1234 in pids


def test_skips_nosuchprocess():
    """psutil.NoSuchProcess raised mid-iteration is swallowed, not propagated."""
    good = _fake_proc(100, "ok.exe")
    raising = MagicMock()
    raising.pid = 200
    raising.as_dict.side_effect = psutil.NoSuchProcess(pid=200)
    with patch("fivenines_agent.processes.psutil.process_iter",
               return_value=iter([good, raising])):
        result = processes()
    pids = [p["pid"] for p in result]
    assert pids == [100]


class _Process(psutil.Process):
    """This very process, under the uid given (or failing with the error)."""

    def __init__(self, uid):
        super().__init__()
        self._uid = uid

    @memoize_when_activated  # as psutil's own, or oneshot() refuses it
    def uids(self):
        if isinstance(self._uid, Exception):
            raise self._uid
        return SimpleNamespace(real=self._uid)


def _user_names(uids, names):
    """The user names processes() gives to processes of *uids* where the
    system knows *names*, and the uids it asked the system for."""
    asked = []

    def getpwuid(uid):
        asked.append(uid)
        return SimpleNamespace(pw_name=names[uid])  # KeyError: no such user

    with patch("pwd.getpwuid", getpwuid), patch(
        "psutil.process_iter", return_value=iter([_Process(uid) for uid in uids])
    ):
        rows = processes()
    assert all(set(row) == KEYS for row in rows)
    return [row["username"] for row in rows], asked


@by_uid
def test_each_uid_is_looked_up_once_per_tick():
    uids = [0, 100000, 0, 33, 100000, 0, 100000]
    names, asked = _user_names(uids, {0: "root", 33: "www-data"})
    assert names == ["root", "100000", "root", "www-data", "100000", "root", "100000"]
    assert sorted(asked) == [0, 33, 100000]


@by_uid
def test_renamed_and_deleted_users_are_seen_at_the_next_tick():
    assert _user_names([1000, 1001], {1000: "old", 1001: "gone"})[0] == ["old", "gone"]
    assert _user_names([1000, 1001], {1000: "new"})[0] == ["new", "1001"]


@by_uid
def test_a_process_whose_uids_cannot_be_read_has_no_user_name():
    names, asked = _user_names([psutil.AccessDenied(1), 0], {0: "root"})
    assert names == [None, "root"]
    assert asked == [0]


@by_uid
def test_a_process_that_ends_before_its_uids_are_read_is_skipped():
    assert _user_names([psutil.NoSuchProcess(1), 0], {0: "root"})[0] == ["root"]


def test_the_user_names_of_this_machine_are_psutils():
    def psutils():
        return {p.pid: p.info["username"] for p in psutil.process_iter(["username"])}

    before, rows, after = psutils(), processes(), psutils()
    assert rows and all(set(row) == KEYS for row in rows)
    # Not the processes that started, ended or changed user meanwhile.
    steady = [
        row for row in rows if before.get(row["pid"], 0) == after.get(row["pid"], 1)
    ]
    assert steady
    for row in steady:
        assert row["username"] == before[row["pid"]]


def test_on_windows_the_user_name_is_psutils_own():
    """No uid there: psutil reads the name from the process itself."""
    proc = _fake_proc(4, "System")
    del proc.as_dict.return_value["uids"]
    with patch("platform.system", return_value="Windows"), patch(
        "psutil.process_iter", return_value=iter([proc])
    ):
        assert processes()[0]["username"] == "test"
    assert "username" in proc.as_dict.call_args.kwargs["attrs"]
    assert "uids" not in proc.as_dict.call_args.kwargs["attrs"]
