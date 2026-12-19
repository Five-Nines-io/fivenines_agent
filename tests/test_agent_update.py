"""The agent's side of auto-update: update_request, the health records,
agent.lock and the agent_update payload block (agent_update.py)."""

import errno
import os
import re
import stat
import subprocess
import sys
import tempfile
import textwrap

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
        lambda path, content: writes.append(content) or real(path, content),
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
        tempfile,
        "mkstemp",
        lambda **kw: (_ for _ in ()).throw(OSError(errno.ENOSPC, "full")),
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


def test_status_fields_outside_their_grammar_read_null(tmp_path):
    text = (
        "updater=windows\nenabled=1\nupdater_version=v1\nhigh_water=1.2\n"
        f"last_run={NOW + 50}\nlast_result=rolled_back\nlast_reason=Free Text!\n"
        "last_version=latest\nlast_at=yesterday\nupdater=systemd\nno equals sign\n"
    )
    block = updater_status(_status(tmp_path, text), now=NOW)
    assert block["updater"] == "windows"  # the first of a repeated key
    assert block["updater_version"] is None
    assert block["high_water"] is None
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
    monkeypatch.setattr(agent_update, "status_path", lambda directory: None)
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
    monkeypatch.setattr(agent_update, "status_path", lambda d: seen.append(d))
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
