"""The agent's side of auto-update: update_request, the health records,
agent.lock and the agent_update payload block (agent_update.py)."""

import errno
import os
import re
import stat
import subprocess
import sys
import textwrap
import time
from unittest.mock import MagicMock

import pytest

from fivenines_agent import agent_update, state_file
from fivenines_agent.agent_update import (
    HealthRecords,
    UpdateRequest,
    acquire_agent_lock,
    updater_status,
)

NOW = 1765965600

posix_only = pytest.mark.skipif(
    sys.platform == "win32", reason="FIFOs, symlinks and POSIX modes"
)


# --- grammars ---------------------------------------------------------------


@pytest.mark.parametrize("value", ["1.25.0", "0.0.0", "9999.0.10", "10.200.3000"])
def test_version_grammar_accepts_releases(value):
    assert agent_update.VERSION_RE.fullmatch(value)


@pytest.mark.parametrize(
    "value",
    ["1.25", "1.25.0.1", "01.2.3", "1.2.3-rc1", "10000.0.0", " 1.2.3", "1.2.3\n", ""],
)
def test_version_grammar_refuses_anything_else(value):
    assert agent_update.VERSION_RE.fullmatch(value) is None


def test_version_key_sorts_numerically():
    assert sorted(["1.10.0", "1.9.9", "1.9.10"], key=agent_update.version_key) == [
        "1.9.9",
        "1.9.10",
        "1.10.0",
    ]


# --- update_request -----------------------------------------------------------


def _request(tmp_path, own="1.24.6"):
    return UpdateRequest(own, str(tmp_path))


def _config(value=None, enabled=True, **extra):
    config = {"enabled": enabled, **extra}
    if value is not None:
        config["agent_update"] = value
    return config


@posix_only
def test_request_written_owner_only_when_the_version_differs(tmp_path):
    req = _request(tmp_path)
    req.apply(_config({"version": "1.25.0", "retry": "r-1:a.b_c"}))
    path = tmp_path / "update_request"
    assert path.read_text() == "version=1.25.0\nretry=r-1:a.b_c\n"
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert len(path.read_bytes()) < agent_update.MAX_REQUEST_BYTES
    # No temp file left beside it.
    assert os.listdir(tmp_path) == ["update_request"]


def test_request_without_retry_writes_an_empty_retry_line(tmp_path):
    req = _request(tmp_path)
    req.apply(_config({"version": "1.25.0"}))
    assert (tmp_path / "update_request").read_text() == "version=1.25.0\nretry=\n"


def test_request_rewritten_only_when_its_content_changes(tmp_path, monkeypatch):
    req = _request(tmp_path)
    writes = []
    real = agent_update.write_state_file
    monkeypatch.setattr(
        agent_update,
        "write_state_file",
        lambda path, content, **kw: writes.append(content) or real(path, content, **kw),
    )
    for _ in range(3):
        req.apply(_config({"version": "1.25.0"}))
    req.apply(_config({"version": "1.25.1"}))
    assert writes == ["version=1.25.0\nretry=\n", "version=1.25.1\nretry=\n"]


def test_request_left_alone_when_already_on_disk_at_start(tmp_path, monkeypatch):
    (tmp_path / "update_request").write_bytes(b"version=1.25.0\nretry=\n")
    monkeypatch.setattr(
        agent_update,
        "write_state_file",
        lambda *a: pytest.fail("rewrote an identical request"),
    )
    _request(tmp_path).apply(_config({"version": "1.25.0"}))


def test_request_removed_when_the_key_disappears(tmp_path):
    req = _request(tmp_path)
    req.apply(_config({"version": "1.25.0"}))
    req.apply(_config())
    assert not (tmp_path / "update_request").exists()


def test_request_removed_when_the_version_is_the_agents_own(tmp_path):
    (tmp_path / "update_request").write_bytes(b"version=1.25.0\nretry=\n")
    _request(tmp_path, own="1.25.0").apply(_config({"version": "1.25.0"}))
    assert not (tmp_path / "update_request").exists()


def test_no_request_and_no_file_is_a_no_op(tmp_path, monkeypatch):
    monkeypatch.setattr(
        agent_update, "_remove", lambda path: pytest.fail("removed nothing")
    )
    _request(tmp_path).apply(_config())


@pytest.mark.parametrize("config", [None, {}, {"enabled": None}, ["x"]])
def test_a_config_the_server_never_sent_changes_nothing(tmp_path, config):
    (tmp_path / "update_request").write_bytes(b"version=1.25.0\nretry=\n")
    _request(tmp_path).apply(config)
    assert (tmp_path / "update_request").exists()


def test_a_disabled_host_still_follows_the_config(tmp_path):
    _request(tmp_path).apply(_config({"version": "1.25.0"}, enabled=False))
    assert (tmp_path / "update_request").exists()


@pytest.mark.parametrize(
    "value, message",
    [
        ("1.25.0", "not an object"),
        ({"version": "1.25.0-rc1"}, "not X.Y.Z"),
        ({"version": 125}, "not X.Y.Z"),
        ({}, "not X.Y.Z"),
    ],
)
def test_an_invalid_value_is_no_request_and_logged_once(
    tmp_path, capsys, value, message
):
    (tmp_path / "update_request").write_bytes(b"version=1.25.0\nretry=\n")
    req = _request(tmp_path)
    req.apply(_config(value))
    req.apply(_config(value))
    assert not (tmp_path / "update_request").exists()
    out = capsys.readouterr().out
    assert out.count(message) == 1
    # Never the server's value itself.
    assert "rc1" not in out


@pytest.mark.parametrize("retry", ["bad nonce", "x" * 65, 7, ""])
def test_an_invalid_retry_is_dropped_alone(tmp_path, capsys, retry):
    req = _request(tmp_path)
    req.apply(_config({"version": "1.25.0", "retry": retry}))
    assert (tmp_path / "update_request").read_text() == "version=1.25.0\nretry=\n"
    assert "not a nonce" in capsys.readouterr().out


@posix_only
def test_an_unexpected_file_at_the_request_path_is_replaced(tmp_path):
    os.mkfifo(tmp_path / "update_request")
    _request(tmp_path).apply(_config({"version": "1.25.0"}))
    path = tmp_path / "update_request"
    assert stat.S_ISREG(path.lstat().st_mode)
    assert path.read_text() == "version=1.25.0\nretry=\n"


@posix_only
def test_a_symlink_at_the_request_path_is_replaced_not_followed(tmp_path):
    target = tmp_path / "elsewhere"
    target.write_text("keep")
    os.symlink(target, tmp_path / "update_request")
    _request(tmp_path).apply(_config({"version": "1.25.0"}))
    assert target.read_text() == "keep"
    assert not (tmp_path / "update_request").is_symlink()


def test_a_failed_write_is_retried_on_the_next_apply(tmp_path, monkeypatch, capsys):
    req = _request(tmp_path)
    monkeypatch.setattr(
        state_file,
        "_create_temp",
        lambda *a: (_ for _ in ()).throw(OSError(errno.ENOSPC, "full")),
    )
    req.apply(_config({"version": "1.25.0"}))
    assert "cannot write" in capsys.readouterr().out
    monkeypatch.undo()
    req.apply(_config({"version": "1.25.0"}))
    assert (tmp_path / "update_request").exists()


def test_a_failed_write_removes_its_temp_file(tmp_path, monkeypatch):
    monkeypatch.setattr(
        agent_update.os,
        "replace",
        lambda *a: (_ for _ in ()).throw(OSError(errno.EXDEV, "no")),
    )
    assert agent_update.write_state_file(str(tmp_path / "f"), "x") is False
    assert os.listdir(tmp_path) == []


# Value: protects=the temp file is `.<name>.fivenines-tmp.` plus mkstemp's 8
# characters, the agent's own namespace and the only shape the uninstallers'
# cleanup globs remove; fails_when=the prefix goes back to `<name>.`, whose
# `progress.*` glob deleted any progress.json of another program in a shared
# config directory; why_new=no test named the temp file; seam=os.replace;
# no_claim=the shell globs (ci/test-signing.sh).
def test_the_temp_file_name_is_the_shape_the_uninstallers_remove(tmp_path, monkeypatch):
    seen = []
    real_replace = os.replace
    monkeypatch.setattr(
        agent_update.os, "replace", lambda a, b: (seen.append(a), real_replace(a, b))
    )
    assert agent_update.write_state_file(str(tmp_path / "progress"), "x=1\n")
    assert re.fullmatch(
        r"\.progress\.fivenines-tmp\.[a-z0-9_]{8}", os.path.basename(seen[0])
    )


# Value: protects=state files are LF whatever the platform (the contract, and
# the read-back that keeps a restart from rewriting update_request);
# fails_when=the file is written in text mode, CRLF on Windows; why_new=the
# Linux tests could not tell; seam=none; no_claim=the Windows updater.
def test_state_files_are_written_as_bytes(tmp_path):
    path = tmp_path / "update_request"
    assert agent_update.write_state_file(str(path), "version=1.25.0\nretry=\n")
    assert path.read_bytes() == b"version=1.25.0\nretry=\n"


# Value: protects=a refused fchmod (an SELinux module older than 1.4, which
# grants no setattr) neither fails the write nor leaks the descriptor;
# fails_when=restrict_to_owner's error escapes (the record is never written)
# or the fd is left open (EMFILE after hours of ticks); why_new=the review
# found the leak; seam=restrict_to_owner; no_claim=a real SELinux denial.
@posix_only
def test_a_refused_fchmod_neither_fails_nor_leaks(tmp_path, monkeypatch):
    def refuse(fd):
        raise PermissionError(errno.EACCES, "denied")

    monkeypatch.setattr(state_file, "restrict_to_owner", refuse)
    before = len(os.listdir("/proc/self/fd"))
    for _ in range(20):
        assert agent_update.write_state_file(str(tmp_path / "acked"), "ok=1\n")
    assert len(os.listdir("/proc/self/fd")) == before
    assert stat.S_IMODE((tmp_path / "acked").stat().st_mode) == 0o600


# Value: protects=content that is not ASCII is refused without a temp file
# left behind; fails_when=a ValueError escapes write_state_file; why_new=the
# write is now bytes; seam=none; no_claim=what callers pass (ASCII by
# construction).
def test_content_that_is_not_ascii_is_refused(tmp_path, capsys):
    assert agent_update.write_state_file(str(tmp_path / "f"), "\u00e9") is False
    assert os.listdir(tmp_path) == []
    assert "cannot write" in capsys.readouterr().out


def test_a_failed_remove_is_logged_and_retried(tmp_path, monkeypatch, capsys):
    (tmp_path / "update_request").write_bytes(b"version=1.25.0\nretry=\n")
    req = _request(tmp_path)
    real_unlink = os.unlink
    monkeypatch.setattr(
        agent_update.os,
        "unlink",
        lambda p: (_ for _ in ()).throw(PermissionError(errno.EACCES, "no")),
    )
    req.apply(_config())
    assert "cannot remove" in capsys.readouterr().out
    monkeypatch.setattr(agent_update.os, "unlink", real_unlink)
    req.apply(_config())
    assert not (tmp_path / "update_request").exists()


def test_a_request_removed_by_someone_else_is_fine(tmp_path):
    assert agent_update._remove(str(tmp_path / "gone")) is True


@pytest.mark.parametrize("known", [False, True])
def test_a_stopping_agent_removes_what_is_no_longer_asked_for_and_writes_nothing(
    tmp_path, monkeypatch, known
):
    path = tmp_path / "update_request"
    asked = {"enabled": False, "agent_update": {"version": "1.25.0"}}
    assert _request(tmp_path).apply(asked) is True
    stopping = []
    request = agent_update.UpdateRequest(
        "1.24.6", str(tmp_path), stopping=lambda: bool(stopping)
    )
    stopping.append(True)
    if known:
        assert request.apply(asked) is False
    # A config never fetched says nothing, and the request still asked for stays.
    for config in (None, {"enabled": None}, asked):
        assert request.apply(config) is False
        assert path.exists()

    def refused(path):
        raise PermissionError("no")

    with monkeypatch.context() as patched:
        patched.setattr(agent_update.os, "unlink", refused)
        assert request.apply({"enabled": True}) is False
    assert path.exists()
    # Another version: the old request goes, the new one is the next agent's.
    other = {"enabled": True, "agent_update": {"version": "1.26.0"}}
    assert request.apply(other) is False
    assert not path.exists()
    assert request.apply(other) is False
    assert os.listdir(tmp_path) == []
    # What it removed it knows to be gone.
    assert request.held() is None
    stopping.clear()
    assert request.apply(asked) is True


def test_a_request_that_cannot_be_replaced_goes(tmp_path, monkeypatch, capsys):
    """The old one, also when the new one finds no room."""
    request = _request(tmp_path)
    assert request.apply(_config({"version": "1.25.0"})) is True

    def full(*_args):
        raise OSError(errno.ENOSPC, "full")

    with monkeypatch.context() as patched:
        patched.setattr(state_file, "_create_temp", full)
        assert request.apply(_config({"version": "1.26.0"})) is False
    assert "cannot write" in capsys.readouterr().out
    assert os.listdir(tmp_path) == []
    assert request.apply(_config({"version": "1.26.0"})) is True


def test_the_install_of_a_config_only_removes(tmp_path):
    """The loop alone writes."""
    request, path = _request(tmp_path), tmp_path / "update_request"
    asked, other = _config({"version": "1.25.0"}), _config({"version": "1.26.0"})
    request.withdraw(asked)
    assert not path.exists()
    assert request.apply(asked) is True
    request.withdraw(asked)
    assert path.read_bytes() == b"version=1.25.0\nretry=\n"
    # Replaced: the old one goes with the install, the new one comes at the pass.
    request.withdraw(other)
    assert not path.exists()
    assert request.apply(other) is True
    assert request.apply(other) is False
    assert path.read_bytes() == b"version=1.26.0\nretry=\n"


def test_a_request_for_the_same_version_is_replaced_and_never_missing(
    tmp_path, monkeypatch
):
    """Only its nonce changes, and it changes in one go."""
    request, path = _request(tmp_path), tmp_path / "update_request"
    again = _config({"version": "1.25.0", "retry": "b"})
    request.apply(_config({"version": "1.25.0", "retry": "a"}))
    request.withdraw(again)
    assert path.read_bytes() == b"version=1.25.0\nretry=a\n"
    with monkeypatch.context() as patched:
        patched.setattr(agent_update, "write_state_file", lambda *_a, **_k: False)
        assert request.apply(again) is False
    assert request.leftover and path.exists()
    with monkeypatch.context() as patched:
        patched.setattr(agent_update, "_remove", MagicMock(side_effect=AssertionError))
        assert request.apply(again) is True
    assert path.read_bytes() == b"version=1.25.0\nretry=b\n"
    assert not request.leftover
    # Not what this agent writes, so for no version.
    for odd in (b"", b"\xff", b"\nversion=1.25.0\n"):
        path.write_bytes(odd)
        _request(tmp_path).withdraw(again)
        assert not path.exists()


def test_a_request_goes_before_the_line_that_says_why(tmp_path, monkeypatch):
    request = _request(tmp_path)
    request.apply(_config({"version": "1.25.0"}))
    monkeypatch.setattr(agent_update, "log", MagicMock(side_effect=MemoryError))
    with pytest.raises(MemoryError):
        request.withdraw(_config({"version": "odd"}))
    assert os.listdir(tmp_path) == []


# Value: protects=the request on disk is what the server asks for, whatever went
# wrong the last time the file was changed; fails_when=what the agent remembers of the file
# is set after a call that can fail, a log line included; why_new=found by a
# review (#443); seam=each call of a change, and each return from one, as
# sys.setprofile tells of them, raises once; no_claim=memory that never comes back.
@pytest.mark.parametrize("back", [False, True], ids=["then none", "then the first"])
@pytest.mark.parametrize("changed_to", [None, {"version": "1.26.0"}])
@pytest.mark.parametrize("there", [None, {"version": "1.25.0"}])
def test_after_a_change_that_fails_at_any_call_the_next_one_is_right(
    tmp_path, there, changed_to, back
):
    path, failed_at, left = tmp_path / "update_request", 0, 0

    def fail(_frame, _event, arg):
        if arg is not sys.setprofile:
            seen[0] += 1
            if seen[0] == failed_at:
                raise MemoryError

    while True:
        failed_at += 1
        request, seen = _request(tmp_path), [0]
        request.apply(_config(there))
        sys.setprofile(fail)
        try:
            request.apply(_config(changed_to))
        except MemoryError:
            pass
        finally:
            sys.setprofile(None)
        left += path.exists()
        if back:
            request.apply(_config(there))
            assert path.exists() is (there is not None), failed_at
        request.withdraw(_config())
        assert not path.exists(), failed_at
        if seen[0] < failed_at:
            break
    assert failed_at > (5 if there is changed_to else 20)
    assert (left > 1) is (there is not changed_to)


def test_a_request_is_read_once_and_one_that_cannot_be_read_is_there(
    tmp_path, monkeypatch
):
    path = tmp_path / "update_request"
    assert _request(tmp_path).held() is None
    path.write_bytes(b"version=1.25.0\nretry=\n")
    reads = []
    read = agent_update._read_bounded
    monkeypatch.setattr(
        agent_update, "_read_bounded", lambda *a: reads.append(a) or read(*a)
    )
    request = _request(tmp_path)
    assert request.held() == request.held() == "version=1.25.0\nretry=\n"
    request.apply({"enabled": True, "agent_update": {"version": "1.25.0"}})
    assert len(reads) == 1
    path.write_bytes(b"\xff" * 10)
    request = _request(tmp_path)
    assert request.held() == ""
    request.apply({"enabled": True})
    assert not path.exists()


# --- health records -------------------------------------------------------------


def _lines(path):
    return dict(line.split("=", 1) for line in path.read_text().splitlines())


@posix_only
def test_progress_counts_completed_ticks(tmp_path, monkeypatch):
    monkeypatch.setattr(agent_update, "boot_id", lambda: "abc-123")
    monkeypatch.setattr(agent_update, "uptime", lambda: "4242.17")
    records = HealthRecords("1.25.0", str(tmp_path))
    records.tick_completed(60)
    records.tick_completed(30.5)
    values = _lines(tmp_path / "progress")
    assert values["pid"] == str(os.getpid())
    assert values["version"] == "1.25.0"
    assert values["boot_id"] == "abc-123"
    assert values["uptime"] == "4242.17"
    assert values["ticks"] == "2"
    assert values["idle_ticks"] == "0"
    assert values["interval"] == "30"
    assert int(values["time"]) > 0
    assert stat.S_IMODE((tmp_path / "progress").stat().st_mode) == 0o600


def test_progress_without_proc_leaves_boot_id_and_uptime_out(tmp_path, monkeypatch):
    monkeypatch.setattr(agent_update, "boot_id", lambda: None)
    monkeypatch.setattr(agent_update, "uptime", lambda: None)
    HealthRecords("1.25.0", str(tmp_path)).tick_completed(60)
    values = _lines(tmp_path / "progress")
    assert "boot_id" not in values and "uptime" not in values


def test_idle_ticks_count_apart(tmp_path):
    records = HealthRecords("1.25.0", str(tmp_path))
    records.tick_idle(0.2)
    records.tick_idle(60)
    records.tick_completed(60)
    values = _lines(tmp_path / "progress")
    assert (values["ticks"], values["idle_ticks"]) == ("1", "2")


def test_acked_counts_each_outcome(tmp_path):
    records = HealthRecords("1.25.0", str(tmp_path))
    for outcome in ("network", "network", "ok", "answer"):
        records.metrics_sent(outcome)
    values = _lines(tmp_path / "acked")
    assert (values["ok"], values["network"], values["answer"]) == ("1", "2", "1")
    assert values["last"] == "answer"
    assert values["pid"] == str(os.getpid())


@pytest.mark.skipif(not os.path.exists("/proc/uptime"), reason="Linux only")
def test_boot_id_and_uptime_read_proc():
    assert agent_update.boot_id()
    assert float(agent_update.uptime()) > 0


@pytest.mark.parametrize(
    "boot, up, want_boot, want_up",
    [
        (b"e3b0c442-98fc-1c14-9afb-f4c8996fb924\n", b"12.34 56.78\n", True, "12.34"),
        (b"not hex!\n", b"x y\n", None, None),
        (b"", b"", None, None),
    ],
)
def test_boot_id_and_uptime_shapes(monkeypatch, boot, up, want_boot, want_up):
    files = {"/proc/sys/kernel/random/boot_id": boot, "/proc/uptime": up}
    monkeypatch.setattr(
        agent_update, "_read_bounded", lambda path, n, nofollow=True: files[path]
    )
    assert (agent_update.boot_id() is not None) == bool(want_boot)
    assert agent_update.uptime() == want_up


def test_boot_id_and_uptime_unreadable(monkeypatch):
    def fail(*a, **kw):
        raise FileNotFoundError

    monkeypatch.setattr(agent_update, "_read_bounded", fail)
    assert agent_update.boot_id() is None
    assert agent_update.uptime() is None


# --- the updater's status --------------------------------------------------------


def _status(tmp_path, text):
    path = tmp_path / "status"
    path.write_bytes(text if isinstance(text, bytes) else text.encode())
    return str(path)


FULL = textwrap.dedent(f"""\
    updater=systemd
    updater_version=1.25.0
    enabled=1
    last_run={NOW - 212}
    high_water=1.25.0
    min_version=1.9.10
    on_disk=1.25.0 1.24.6 junk 1.9.10
    last_version=1.25.0
    last_from=1.24.6
    last_result=installed
    last_reason=
    last_at={NOW - 3600}
    """)


def test_status_is_the_payload_block(tmp_path):
    assert updater_status(_status(tmp_path, FULL), now=NOW) == {
        "updater": "systemd",
        "updater_version": "1.25.0",
        "enabled": True,
        "last_run_age_s": 212,
        "high_water": "1.25.0",
        "min_version": "1.9.10",
        "on_disk": ["1.9.10", "1.24.6", "1.25.0"],
        "last": {
            "version": "1.25.0",
            "from": "1.24.6",
            "result": "installed",
            "reason": None,
            "age_s": 3600,
        },
        "error": None,
    }


def test_status_without_a_last_attempt(tmp_path):
    block = updater_status(_status(tmp_path, "updater=openrc\nenabled=0\n"), now=NOW)
    assert block["last"] is None
    assert block["enabled"] is False
    assert block["on_disk"] == []
    assert block["last_run_age_s"] is None
    assert block["high_water"] is None
    assert block["min_version"] is None  # an updater from before it


def test_status_fields_outside_their_grammar_read_null(tmp_path):
    text = (
        "updater=windows\nenabled=1\nupdater_version=v1\nhigh_water=1.2\nmin_version=01.2.3\n"
        f"last_run={NOW + 50}\nlast_result=rolled_back\nlast_reason=Free Text!\n"
        "last_version=latest\nlast_at=yesterday\nupdater=systemd\nno equals sign\n"
    )
    block = updater_status(_status(tmp_path, text), now=NOW)
    assert block["updater"] == "windows"  # the first of a repeated key
    assert block["updater_version"] is None
    assert block["high_water"] is None
    assert block["min_version"] is None
    assert block["last_run_age_s"] is None  # in the future
    assert block["last"] == {
        "version": None,
        "from": None,
        "result": "rolled_back",
        "reason": None,
        "age_s": None,
    }


def test_status_on_disk_is_capped(tmp_path):
    versions = " ".join(f"1.{i}.0" for i in range(20))
    block = updater_status(
        _status(tmp_path, f"updater=user\nenabled=1\non_disk={versions}\n"), now=NOW
    )
    assert block["on_disk"] == [f"1.{i}.0" for i in range(12, 20)]


def test_status_unknown_result_is_no_last(tmp_path):
    block = updater_status(
        _status(tmp_path, "updater=systemd\nenabled=1\nlast_result=exploded\n"), now=NOW
    )
    assert block["last"] is None


def test_no_status_file_is_null(tmp_path):
    assert updater_status(str(tmp_path / "status"), now=NOW) is None
    assert updater_status(str(tmp_path / "missing" / "status"), now=NOW) is None


def test_status_under_a_file_is_null(tmp_path):
    (tmp_path / "file").write_text("")
    assert updater_status(str(tmp_path / "file" / "status"), now=NOW) is None


@pytest.mark.parametrize(
    "text, error",
    [
        ("updater=cron\nenabled=1\n", "malformed"),
        ("updater=systemd\nenabled=yes\n", "malformed"),
        (b"updater=systemd\nenabled=1\n\xff\n", "malformed"),
        ("x" * (agent_update.MAX_STATUS_BYTES + 1), "too_large"),
    ],
)
def test_status_that_cannot_be_read_is_an_error_block(tmp_path, text, error):
    block = updater_status(_status(tmp_path, text), now=NOW)
    assert block["error"] == error
    assert block["enabled"] is False
    assert block["updater"] is None


@posix_only
def test_status_fifo_is_refused_unread(tmp_path):
    os.mkfifo(tmp_path / "status")
    assert updater_status(str(tmp_path / "status"), now=NOW)["error"] == "not_regular"


@posix_only
def test_status_symlink_is_refused(tmp_path):
    (tmp_path / "real").write_text(FULL)
    os.symlink(tmp_path / "real", tmp_path / "status")
    assert updater_status(str(tmp_path / "status"), now=NOW)["error"] == "unreadable"


def test_status_uses_the_wall_clock_by_default(tmp_path, monkeypatch):
    monkeypatch.setattr(agent_update.time, "time", lambda: NOW + 10)
    block = updater_status(_status(tmp_path, FULL))
    assert block["last_run_age_s"] == 222


def test_status_path_follows_the_platform(monkeypatch):
    monkeypatch.setattr(agent_update, "status_path", lambda directory, install: None)
    assert updater_status() is None


@pytest.mark.parametrize(
    "windows, cfg, program_data, want",
    [
        (False, "/etc/fivenines_agent", None, "/var/lib/fivenines-updater/status"),
        (False, "/home/u/.config/fivenines_agent", None, None),
        (
            True,
            os.path.join("D:", "PD", "fivenines_agent"),
            os.path.join("D:", "PD"),
            os.path.join("D:", "PD", "fivenines_updater", "status"),
        ),
        (True, os.path.join("E:", "other"), os.path.join("D:", "PD"), None),
        (
            True,
            os.path.join(r"C:\ProgramData", "fivenines_agent"),
            None,
            os.path.join(r"C:\ProgramData", "fivenines_updater", "status"),
        ),
    ],
)
def test_status_path(monkeypatch, windows, cfg, program_data, want):
    monkeypatch.setattr(agent_update, "is_windows", lambda: windows)
    monkeypatch.setattr(agent_update, "config_dir", lambda: cfg)
    if program_data is None:
        monkeypatch.delenv("ProgramData", raising=False)
    else:
        monkeypatch.setenv("ProgramData", program_data)
    assert agent_update.status_path() == want


# Value: protects=the config directory the agent's state files use decides
# the status file, spelled with a trailing slash or not; fails_when=the
# comparison is on the raw string, or status_path ignores `directory` (the
# agent's CONFIG_DIR, read before .env); why_new=the review found both;
# seam=is_windows; no_claim=Windows spellings (test_status_path).
def test_status_path_takes_the_agents_directory(monkeypatch):
    monkeypatch.setattr(agent_update, "is_windows", lambda: False)
    monkeypatch.setattr(agent_update, "config_dir", lambda: "/elsewhere")
    assert agent_update.status_path("/etc/fivenines_agent/") == LINUX_STATUS
    assert agent_update.status_path("/etc/x/../fivenines_agent") == LINUX_STATUS
    assert agent_update.status_path() is None
    seen = []
    monkeypatch.setattr(agent_update, "status_path", lambda d, i: seen.append(d))
    assert updater_status(directory="/etc/fivenines_agent") is None
    assert seen == ["/etc/fivenines_agent"]


# Value: protects=the comparison is on the resolved path: a `..` through a
# symbolic link that lands elsewhere is another installation, and a link to
# the default directory is the default; fails_when=status_path compares
# lexically (normpath); why_new=Codex's fix-pass finding; seam=the default
# directory; no_claim=Windows junctions.
@posix_only
def test_status_path_resolves_links(tmp_path, monkeypatch):
    real = tmp_path / "etc" / "fivenines_agent"
    real.mkdir(parents=True)
    (tmp_path / "other" / "sub" / "deep").mkdir(parents=True)
    (tmp_path / "a").mkdir()
    os.symlink(tmp_path / "other" / "sub" / "deep", tmp_path / "a" / "link")
    os.symlink(real, tmp_path / "alias")
    monkeypatch.setattr(agent_update, "is_windows", lambda: False)
    monkeypatch.setattr(agent_update, "LINUX_DEFAULT_CONFIG_DIR", str(real))
    # Lexically the default directory; on disk other/etc/fivenines_agent.
    lexical = os.path.join(
        str(tmp_path / "a" / "link"), "..", "..", "etc", "fivenines_agent"
    )
    assert os.path.normpath(lexical) == str(real)
    assert agent_update.status_path(lexical) is None
    assert agent_update.status_path(str(tmp_path / "alias")) == LINUX_STATUS


LINUX_STATUS = "/var/lib/fivenines-updater/status"


# --- agent.lock -------------------------------------------------------------------

_HOLD = textwrap.dedent("""\
    import sys, time
    from fivenines_agent.agent_update import acquire_agent_lock
    state, fd = acquire_agent_lock(sys.argv[1])
    print(state, flush=True)
    time.sleep(30)
    """)


def test_lock_held_then_busy_for_another_process(tmp_path):
    holder = subprocess.Popen(
        [sys.executable, "-c", _HOLD, str(tmp_path)],
        stdout=subprocess.PIPE,
        text=True,
    )
    try:
        assert holder.stdout.readline().strip() == "held"
        assert acquire_agent_lock(str(tmp_path)) == ("busy", None)
    finally:
        holder.kill()
        holder.wait()
    # Windows releases a dead process's byte-range locks asynchronously
    # ("depends upon available system resources"): the agent waits for the
    # lock (LOCK_WAIT), so does this test, briefly.
    deadline = time.monotonic() + 10
    state, fd = acquire_agent_lock(str(tmp_path))
    while state == "busy" and time.monotonic() < deadline:
        time.sleep(0.1)
        state, fd = acquire_agent_lock(str(tmp_path))
    try:
        assert state == "held"
        if sys.platform != "win32":
            assert stat.S_IMODE(os.fstat(fd).st_mode) == 0o600
        # Not inherited by the agent's children.
        assert os.get_inheritable(fd) is False
    finally:
        os.close(fd)


def test_lock_cannot_be_opened(tmp_path, capsys):
    assert acquire_agent_lock(str(tmp_path / "missing")) == ("error", None)
    assert "cannot open" in capsys.readouterr().out


@posix_only
def test_lock_symlink_is_not_followed(tmp_path):
    (tmp_path / "target").write_text("")
    os.symlink(tmp_path / "target", tmp_path / "agent.lock")
    assert acquire_agent_lock(str(tmp_path)) == ("error", None)


@posix_only
def test_lock_fifo_is_refused(tmp_path, capsys):
    os.mkfifo(tmp_path / "agent.lock")
    assert acquire_agent_lock(str(tmp_path)) == ("error", None)
    assert "not a regular file" in capsys.readouterr().out


@pytest.mark.parametrize(
    "windows, error, state",
    [
        (False, BlockingIOError(errno.EWOULDBLOCK, "busy"), "busy"),
        # Value: protects=on Linux an EACCES from flock (a refusal by a
        # security module: flock reports a held lock as EWOULDBLOCK only)
        # runs the agent without the lock; fails_when=it reads as busy, so
        # every restart exits 1 (a systemd restart loop); why_new=found in
        # the fix pass; seam=_lock_fd, is_windows; no_claim=a real denial.
        (False, PermissionError(errno.EACCES, "denied"), "error"),
        (False, OSError(errno.EDEADLK, "deadlock"), "error"),
        (False, OSError(errno.ENOLCK, "no locks"), "error"),
        (True, BlockingIOError(errno.EWOULDBLOCK, "busy"), "busy"),
        (True, PermissionError(errno.EACCES, "busy"), "busy"),
        (True, OSError(getattr(errno, "EDEADLOCK", errno.EDEADLK), "busy"), "busy"),
        (True, OSError(errno.ENOLCK, "no locks"), "error"),
    ],
)
def test_lock_errors(tmp_path, monkeypatch, windows, error, state):
    def fail(fd):
        raise error

    monkeypatch.setattr(agent_update, "_lock_fd", fail)
    monkeypatch.setattr(agent_update, "is_windows", lambda: windows)
    assert acquire_agent_lock(str(tmp_path)) == (state, None)


def test_lock_uses_msvcrt_on_windows(tmp_path, monkeypatch):
    calls = []

    class FakeMsvcrt:
        LK_NBLCK = 2

        @staticmethod
        def locking(fd, mode, size):
            calls.append((mode, size))

    monkeypatch.setitem(sys.modules, "msvcrt", FakeMsvcrt)
    monkeypatch.setattr(agent_update, "is_windows", lambda: True)
    state, fd = acquire_agent_lock(str(tmp_path))
    os.close(fd)
    assert state == "held"
    assert calls == [(2, 1)]


def test_lock_default_directory_is_the_config_dir(tmp_path, monkeypatch):
    monkeypatch.setattr(agent_update, "config_dir", lambda: str(tmp_path))
    state, fd = acquire_agent_lock()
    os.close(fd)
    assert state == "held"
    assert (tmp_path / "agent.lock").exists()


# Generated by gstack /ship coverage audit
# Value: protects=progress always carries interval >= 1 (the updater's health
# timeout is max(5 min, 3 intervals), and _collection_interval passes a
# sub-second warm-up value through); fails_when=_write_progress writes
# int(interval) without the max(1, ...) floor, shipping interval=0;
# why_new=test_idle_ticks_count_apart ticks at 0.2 but only asserts the last
# (60) interval; seam=none; no_claim=how the updater reads the value.
@pytest.mark.parametrize("interval, want", [(0.2, "1"), (1, "1"), (5.9, "5")])
def test_progress_interval_is_a_whole_second_at_least_one(tmp_path, interval, want):
    records = HealthRecords("1.25.0", str(tmp_path))
    records.tick_idle(interval)
    assert _lines(tmp_path / "progress")["interval"] == want
    records.tick_completed(interval)
    assert _lines(tmp_path / "progress")["interval"] == want


# Generated by gstack /ship coverage audit
# Value: protects=agent.lock is made owner-only even when the file already
# exists (the config-dir state file pattern: os.open's mode applies only at
# creation); fails_when=acquire_agent_lock drops restrict_to_owner, so a
# group/world-readable agent.lock left in a user installation's config dir
# stays openable by others, who could then flock it and keep the agent from
# starting (exit 1, "another agent"); why_new=the only mode
# check is on a freshly created lock, which os.open(..., 0o600) already
# makes 0600; seam=none; no_claim=Windows ACLs.
@posix_only
def test_lock_heals_a_pre_existing_files_mode(tmp_path):
    path = tmp_path / "agent.lock"
    path.write_text("")
    os.chmod(path, 0o644)
    state, fd = acquire_agent_lock(str(tmp_path))
    try:
        assert state == "held"
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
    finally:
        os.close(fd)


# Value: protects=a refused fchmod on agent.lock (an SELinux module older than
# 1.4) still lets the agent take the lock; fails_when=the fchmod error makes
# it run without the lock, so a second agent of the installation can start;
# why_new=the review; seam=restrict_to_owner; no_claim=a real SELinux denial.
def test_lock_is_taken_when_fchmod_is_refused(tmp_path, monkeypatch):
    def refuse(fd):
        raise PermissionError(errno.EACCES, "denied")

    monkeypatch.setattr(agent_update, "restrict_to_owner", refuse)
    state, fd = acquire_agent_lock(str(tmp_path))
    os.close(fd)
    assert state == "held"


def _clock(monkeypatch):
    now = [100.0]
    monkeypatch.setattr(agent_update.time, "monotonic", lambda: now[0])

    def sleep(seconds):
        now[0] += seconds

    monkeypatch.setattr(agent_update.time, "sleep", sleep)
    return now


# Value: protects=start() waits (bounded) for a predecessor still exiting
# (Synology's stop and UNRAID's boot script start the new agent at once);
# fails_when=the wait is dropped (the new agent exits on a lock the old one
# releases a second later, no supervisor restarts it) or unbounded;
# why_new=the red team found the Synology case; seam=_lock_fd, the clock;
# no_claim=a real second process (test_lock_held_then_busy_for_another_process).
def test_lock_waits_for_a_predecessor_then_takes_it(tmp_path, monkeypatch, capsys):
    now = _clock(monkeypatch)
    attempts = []

    def lock(fd):
        attempts.append(now[0])
        if len(attempts) < 4:
            raise BlockingIOError(errno.EWOULDBLOCK, "busy")

    monkeypatch.setattr(agent_update, "_lock_fd", lock)
    state, fd = acquire_agent_lock(str(tmp_path), wait=30)
    os.close(fd)
    assert state == "held"
    assert attempts == [100.0, 100.5, 101.0, 101.5]
    assert capsys.readouterr().out.count("waiting up to 30s") == 1
    # Long enough for a stopping agent's synchronous POST (~45s) and cleanup.
    assert agent_update.LOCK_WAIT >= 90


def test_lock_wait_is_bounded(tmp_path, monkeypatch):
    now = _clock(monkeypatch)

    def lock(fd):
        raise BlockingIOError(errno.EWOULDBLOCK, "busy")

    monkeypatch.setattr(agent_update, "_lock_fd", lock)
    assert acquire_agent_lock(str(tmp_path), wait=30) == ("busy", None)
    assert now[0] == 130.0


# Value: protects=a state file written through `<link>/..` lands where the
# kernel resolves the path; fails_when=mkstemp gets the directory as spelled,
# makes it absolute lexically and fails (or writes elsewhere), so no record
# is ever written for such a CONFIG_DIR; why_new=Codex's third-pass finding;
# seam=none; no_claim=Windows junctions.
@posix_only
def test_a_state_file_follows_the_kernels_resolution(tmp_path):
    (tmp_path / "real" / "sub").mkdir(parents=True)
    (tmp_path / "real" / "cfg").mkdir()
    (tmp_path / "a").mkdir()
    os.symlink(tmp_path / "real" / "sub", tmp_path / "a" / "link")
    path = os.path.join(str(tmp_path / "a" / "link"), "..", "cfg", "progress")
    assert agent_update.write_state_file(path, "a=1\n") is True
    assert (tmp_path / "real" / "cfg" / "progress").read_bytes() == b"a=1\n"
    assert os.listdir(tmp_path / "real" / "cfg") == ["progress"]


# --- the user installation's updater -------------------------------------------


def _user_install(tmp_path, layout="releases"):
    """A user installation in tmp_path/inst, and its agent binary's path."""
    install = tmp_path / "inst"
    install.mkdir()
    (install / "fivenines_updater.sh").write_text("#!/bin/sh\n")
    (install / "start.sh").write_text("#!/bin/sh\n")
    if layout == "releases":
        tree = (
            install / "releases" / "1.30.0-0123456789ab" / "fivenines-agent-linux-amd64"
        )
    else:
        tree = install / "fivenines-agent-linux-amd64"
    tree.mkdir(parents=True)
    binary = tree / "fivenines-agent-linux-amd64"
    binary.write_text("")
    return install, binary


@posix_only
@pytest.mark.parametrize("layout", ["releases", "legacy"])
def test_user_install_dir_from_the_binary(tmp_path, layout):
    install, binary = _user_install(tmp_path, layout)
    assert agent_update.user_install_dir(str(binary)) == str(install)


@posix_only
def test_user_install_dir_through_the_current_link(tmp_path, monkeypatch):
    install, binary = _user_install(tmp_path)
    (install / "current").symlink_to(binary)
    monkeypatch.setattr(agent_update.sys, "frozen", True, raising=False)
    monkeypatch.setattr(agent_update.sys, "executable", str(install / "current"))
    assert agent_update.user_install_dir() == str(install)


def test_user_install_dir_needs_a_release_binary(monkeypatch):
    monkeypatch.delattr(agent_update.sys, "frozen", raising=False)
    assert agent_update.user_install_dir() is None
    monkeypatch.setattr(agent_update, "is_windows", lambda: True)
    assert agent_update.user_install_dir("/x/y/z") is None


@posix_only
@pytest.mark.parametrize("missing", ["fivenines_updater.sh", "start.sh"])
def test_user_install_dir_needs_the_updater_and_start_sh(tmp_path, missing):
    install, binary = _user_install(tmp_path)
    (install / missing).unlink()
    assert agent_update.user_install_dir(str(binary)) is None


@posix_only
def test_user_install_dir_refuses_a_link_or_another_owner(tmp_path, monkeypatch):
    install, binary = _user_install(tmp_path)
    (install / "start.sh").unlink()
    (install / "start.sh").symlink_to(install / "fivenines_updater.sh")
    assert agent_update.user_install_dir(str(binary)) is None
    (install / "start.sh").unlink()
    (install / "start.sh").write_text("")
    other = os.getuid() + 1
    monkeypatch.setattr(agent_update.os, "getuid", lambda: other)
    assert agent_update.user_install_dir(str(binary)) is None


def _journal(install, text):
    state = install / "updater"
    state.mkdir(exist_ok=True)
    (state / "journal").write_text(text)


@pytest.mark.parametrize(
    "text, want",
    [
        ("phase=staged\n", True),
        ("phase=switching\n", True),
        ("phase=restarted\nfinished=0\n", True),
        ("phase=rolling_back\n", True),
        ("phase=committed\nfinished=0\n", True),
        ("phase=rolled_back\nfinished=\n", True),
        ("phase=committed\nfinished=1\n", False),
        ("phase=rolled_back\nfinished=1\n", False),
        ("phase=closed\n", False),
        ("phase=\n", False),
    ],
)
def test_user_journal_open(tmp_path, text, want):
    _journal(tmp_path, text)
    assert agent_update.user_journal_open(str(tmp_path)) is want


def test_user_journal_absent_or_unreadable(tmp_path):
    assert agent_update.user_journal_open(str(tmp_path)) is False
    (tmp_path / "updater").mkdir()
    (tmp_path / "updater" / "journal").write_bytes(b"x" * 5000)
    # Not the updater's shape: its reconcile is the judge.
    assert agent_update.user_journal_open(str(tmp_path)) is True


class _Clock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


class _Child:
    def __init__(self):
        self.running = True

    def poll(self):
        return None if self.running else 0


def _user_updater(tmp_path, monkeypatch):
    starts = []
    children = []

    def fake_popen(argv, **kwargs):
        starts.append((argv, kwargs))
        child = _Child()
        children.append(child)
        return child

    monkeypatch.setattr(agent_update.subprocess, "Popen", fake_popen)
    clock = _Clock()
    updater = agent_update.UserUpdater(
        str(tmp_path), str(tmp_path / "update_request"), clock=clock
    )
    return updater, clock, starts, children


def test_user_updater_starts_on_a_new_request(tmp_path, monkeypatch):
    monkeypatch.setenv("_PYI_APPLICATION_HOME_DIR", "/old/_internal")
    monkeypatch.setenv("_MEIPASS2", "/old")
    monkeypatch.setenv("LD_LIBRARY_PATH", "/old/_internal")
    updater, clock, starts, children = _user_updater(tmp_path, monkeypatch)
    # Nothing to do at the first look: not started.
    assert updater.poll() is False
    assert updater.poll(True) is True
    argv, kwargs = starts[0]
    assert argv == ["/bin/sh", str(tmp_path / "fivenines_updater.sh"), "--once"]
    assert kwargs["start_new_session"] is True
    assert kwargs["cwd"] == str(tmp_path)
    assert kwargs["stdin"] is subprocess.DEVNULL
    env = kwargs["env"]
    assert env["PYINSTALLER_RESET_ENVIRONMENT"] == "1"
    assert "_PYI_APPLICATION_HOME_DIR" not in env and "_MEIPASS2" not in env
    assert "LD_LIBRARY_PATH" not in env
    assert (tmp_path / "updater.log").exists()
    # Never a second one while it runs, and never twice within the gap.
    assert updater.poll(True) is False
    children[0].running = False
    assert updater.poll() is False
    clock.now += agent_update.USER_UPDATER_GAP
    assert updater.poll() is True
    assert len(starts) == 2


def test_user_updater_looks_for_work_at_start_then_hourly(tmp_path, monkeypatch):
    updater, clock, starts, children = _user_updater(tmp_path, monkeypatch)
    _journal(tmp_path, "phase=restarted\n")
    assert updater.poll() is True
    children[0].running = False
    clock.now += 100
    assert updater.poll() is False
    clock.now += agent_update.USER_UPDATER_RECHECK
    assert updater.poll() is True
    children[1].running = False
    _journal(tmp_path, "phase=closed\n")
    (tmp_path / "update_request").write_text("version=9.9.9\nretry=\n")
    clock.now += agent_update.USER_UPDATER_RECHECK
    assert updater.poll() is True
    children[2].running = False
    (tmp_path / "update_request").unlink()
    clock.now += agent_update.USER_UPDATER_RECHECK
    assert updater.poll() is False
    assert len(starts) == 3


def test_user_updater_starts_nothing_once_the_agent_stops(tmp_path, monkeypatch):
    updater, clock, starts, _children = _user_updater(tmp_path, monkeypatch)
    updater._stopping = lambda: True
    _journal(tmp_path, "phase=restarted\n")
    log = tmp_path / "updater.log"
    log.write_text("x" * (agent_update.USER_UPDATER_LOG_MAX + 1))
    assert updater.poll(True) is False
    assert updater.poll() is False
    assert starts == []
    # Nor is its log touched for nothing.
    assert sorted(p.name for p in tmp_path.glob("updater.log*")) == ["updater.log"]


def test_user_updater_asks_again_once_its_log_is_open(tmp_path, monkeypatch):
    updater, clock, starts, _children = _user_updater(tmp_path, monkeypatch)
    updater._stopping = (tmp_path / "updater.log").exists
    assert updater.poll(True) is False
    assert (tmp_path / "updater.log").exists() and starts == []


def test_user_updater_retries_a_failed_start(tmp_path, monkeypatch):
    updater, clock, starts, _children = _user_updater(tmp_path, monkeypatch)

    def refused(argv, **kwargs):
        raise OSError("no /bin/sh")

    monkeypatch.setattr(agent_update.subprocess, "Popen", refused)
    assert updater.poll(True) is False
    monkeypatch.setattr(agent_update.subprocess, "Popen", lambda argv, **kw: _Child())
    assert updater.poll() is False
    clock.now += agent_update.USER_UPDATER_GAP
    assert updater.poll() is True


@posix_only
def test_user_updater_log_cannot_be_opened(tmp_path, monkeypatch):
    updater, clock, starts, _children = _user_updater(tmp_path, monkeypatch)
    (tmp_path / "elsewhere").write_text("")
    (tmp_path / "updater.log").symlink_to(tmp_path / "elsewhere")
    assert updater.poll(True) is False
    assert starts == []


def test_user_updater_reaps_an_ended_child_at_every_pass(tmp_path, monkeypatch):
    updater, clock, starts, children = _user_updater(tmp_path, monkeypatch)
    assert updater.poll(True) is True
    children[0].running = False
    # Nothing wanted: the ended child is still reaped, never left a zombie.
    assert updater.poll() is False
    assert updater._child is None


@posix_only
@pytest.mark.parametrize("kind", ["fifo", "hard_link"])
def test_user_updater_log_must_be_a_regular_file_of_its_own(
    tmp_path, monkeypatch, kind
):
    updater, clock, starts, _children = _user_updater(tmp_path, monkeypatch)
    log_path = tmp_path / "updater.log"
    if kind == "fifo":
        os.mkfifo(log_path)
    else:
        (tmp_path / "other").write_text("")
        os.link(tmp_path / "other", log_path)
    # Refused at once (a FIFO never blocks the loop), nothing started.
    assert updater.poll(True) is False
    assert starts == []


def test_user_updater_log_is_rotated(tmp_path, monkeypatch):
    updater, clock, starts, _children = _user_updater(tmp_path, monkeypatch)
    (tmp_path / "updater.log").write_bytes(
        b"x" * (agent_update.USER_UPDATER_LOG_MAX + 1)
    )
    assert updater.poll(True) is True
    assert (
        tmp_path / "updater.log.1"
    ).stat().st_size > agent_update.USER_UPDATER_LOG_MAX
    assert (tmp_path / "updater.log").stat().st_size == 0


def test_status_path_of_a_user_installation(monkeypatch):
    monkeypatch.setattr(agent_update, "is_windows", lambda: False)
    assert agent_update.status_path(
        "/home/u/.config/fivenines_agent", "/home/u/inst"
    ) == (os.path.join("/home/u/inst", "updater", "status"))
    # The system installation's config directory reads the system updater's.
    assert (
        agent_update.status_path("/etc/fivenines_agent", "/home/u/inst") == LINUX_STATUS
    )


def test_request_apply_says_when_it_wrote(tmp_path):
    request = _request(tmp_path)
    assert request.apply({"enabled": None}) is False
    assert request.apply(_config({"version": "9.9.9"})) is True
    assert request.apply(_config({"version": "9.9.9"})) is False
    assert request.apply(_config()) is False
