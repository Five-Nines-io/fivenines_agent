"""state_file.replace_file, and every config-dir state writer through it
(#394: an interrupted TOKEN write; #389: a refused fchmod)."""

import ctypes
import errno
import os
import re
import stat
import sys
from unittest.mock import patch

import pytest

from fivenines_agent import (
    apk_events,
    dnf_events,
    dpkg_events,
    log_lines,
    machine_id,
    state_file,
    sudo_refusals,
    windows_update_events,
)
from fivenines_agent.docker_image_inventory import ImageInventoryCoordinator
from fivenines_agent.log_capture import CaptureCoordinator
from tests.test_synchronizer_security_scan import make_synchronizer

linux_only = pytest.mark.skipif(
    not sys.platform.startswith("linux"), reason="counts /proc/self/fd"
)
posix_only = pytest.mark.skipif(sys.platform == "win32", reason="POSIX modes")
windows_only = pytest.mark.skipif(sys.platform != "win32", reason="Windows ACLs")


def _open_fds():
    return len(os.listdir("/proc/self/fd"))


def _refuse_fchmod(fd, mode):
    raise PermissionError(errno.EPERM, "Operation not permitted")


def _torn_fdopen(real_fdopen):
    """os.fdopen whose file writes three bytes, then fails (a full disk)."""

    def fdopen(fd, *args, **kwargs):
        f = real_fdopen(fd, *args, **kwargs)

        class Torn:
            def __enter__(self):
                return self

            def __exit__(self, *exc):
                f.close()

            def write(self, data):
                f.write(data[:3])
                f.flush()
                raise OSError(errno.ENOSPC, "No space left on device")

            def fileno(self):
                return f.fileno()

            def flush(self):
                f.flush()

        return Torn()

    return fdopen


def log_lines_thread(tmp_path):
    return log_lines.LogLines(
        None, lambda: "t", str(tmp_path / log_lines.CURSOR_FILE), lambda: False
    )


def log_lines_kept(tmp_path, lines=None):
    lines = lines or log_lines_thread(tmp_path)
    lines._kept = log_lines.Place("s=1", 1)
    lines._save()


# --- the writers (#394, #389) ---


# Value: protects=a token swap cut short (full disk, OOM kill, power loss)
# leaves the previous TOKEN whole, so the restarted agent still
# authenticates; fails_when=the swap writes TOKEN in place again (main read
# 'new' here); why_new=#394; seam=os.fdopen; no_claim=a real power loss.
def test_an_interrupted_token_swap_keeps_the_old_token(tmp_path, monkeypatch):
    (tmp_path / "TOKEN").write_text("old-token")
    monkeypatch.setattr(os, "fdopen", _torn_fdopen(os.fdopen))
    sync = make_synchronizer()
    with patch("fivenines_agent.synchronizer.config_dir", return_value=str(tmp_path)):
        sync._swap_token("new-token-123")
    assert sync.token == "new-token-123"
    assert (tmp_path / "TOKEN").read_text() == "old-token"
    assert sorted(os.listdir(tmp_path)) == ["TOKEN"]


# Value: protects=TOKEN and MACHINE_ID reach the disk before the rename and
# the rename before the call returns; fails_when=durable stops fsyncing the
# file or the directory; why_new=#394 asks for fsync; seam=os.fsync;
# no_claim=what a file system does with an fsync.
@posix_only
def test_the_token_swap_and_machine_id_are_durable(tmp_path, monkeypatch):
    synced = []
    real_fsync = os.fsync
    monkeypatch.setattr(
        os,
        "fsync",
        lambda fd: (synced.append(stat.S_ISDIR(os.fstat(fd).st_mode)), real_fsync(fd)),
    )
    sync = make_synchronizer()
    with patch("fivenines_agent.synchronizer.config_dir", return_value=str(tmp_path)):
        sync._swap_token("new-token-123")
    assert synced == [False, True]
    synced.clear()
    assert machine_id._persist_id(str(tmp_path / "MACHINE_ID"), "id")
    assert synced == [False, True]


# Value: protects=a refused fchmod (SELinux policy 1.3 grants no setattr)
# neither fails the write nor leaks a descriptor, in every writer;
# fails_when=a writer calls fchmod before its descriptor is owned by a file
# object, or lets the refusal fail the write (main leaked one fd per writer
# here); why_new=#389; seam=os.fchmod; no_claim=a real SELinux denial.
@linux_only
def test_every_writer_survives_a_refused_fchmod(tmp_path, monkeypatch):
    monkeypatch.setattr(os, "fchmod", _refuse_fchmod)
    capture = CaptureCoordinator(str(tmp_path / "last_capture_id"))
    images = ImageInventoryCoordinator(str(tmp_path / "image_inventory_done"))
    images._done.append("sha256:abc")
    sync = make_synchronizer()
    lines = log_lines_thread(tmp_path)  # it holds a pipe for as long as it lives
    before = _open_fds()
    for _ in range(3):
        with patch(
            "fivenines_agent.synchronizer.config_dir", return_value=str(tmp_path)
        ):
            sync._swap_token("new-token-123")
        capture._persist("cap-1")
        images._persist()
        dpkg_events.save_cursor(str(tmp_path / "dpkg_log_cursor"), {"a": 1})
        dnf_events.save_cursor(str(tmp_path / "dnf_events_cursor"), {"b": 2})
        apk_events.ApkEvents(str(tmp_path / "apk_events_state")).read({}, 1, 1)
        with patch.object(sudo_refusals, "config_dir", return_value=str(tmp_path)):
            with patch.object(sudo_refusals, "dry_run", return_value=False):
                sudo_refusals._save_state({("wg",): ("fp", 1.0, "refused")})
        assert machine_id._persist_id(str(tmp_path / "MACHINE_ID"), "id")
        log_lines_kept(tmp_path, lines)
    assert _open_fds() == before
    assert (tmp_path / "TOKEN").read_text() == "new-token-123"
    assert (tmp_path / "last_capture_id").read_text() == "cap-1"
    assert (tmp_path / "image_inventory_done").read_text() == "sha256:abc"
    assert (tmp_path / "dpkg_log_cursor").read_text() == '{"a": 1}'
    assert (tmp_path / "dnf_events_cursor").read_text() == '{"b": 2}'
    assert (tmp_path / "sudo_refusals").exists()
    assert (tmp_path / "MACHINE_ID").read_text() == "id"
    assert sorted(os.listdir(tmp_path)) == [
        "MACHINE_ID",
        "TOKEN",
        "apk_events_state",
        "dnf_events_cursor",
        "dpkg_log_cursor",
        "image_inventory_done",
        "last_capture_id",
        "log_lines_cursor",
        "sudo_refusals",
    ]


# Value: protects=each writer keeps the temp file name the uninstallers
# remove (USER_CONFIG_FILES, the cleanup globs); fails_when=a writer's temp
# name changes, so an uninstall leaves it behind; why_new=the writers now
# share one helper; seam=os.replace; no_claim=the shell globs
# (ci/test-signing.sh).
def test_each_writer_keeps_the_temp_name_the_uninstallers_remove(tmp_path, monkeypatch):
    seen = []
    real_replace = os.replace
    monkeypatch.setattr(
        os,
        "replace",
        lambda a, b: (seen.append(os.path.basename(a)), real_replace(a, b)),
    )
    sync = make_synchronizer()
    with patch("fivenines_agent.synchronizer.config_dir", return_value=str(tmp_path)):
        sync._swap_token("new-token-123")
    CaptureCoordinator(str(tmp_path / "last_capture_id"))._persist("cap-1")
    ImageInventoryCoordinator(str(tmp_path / "image_inventory_done"))._persist()
    dpkg_events.save_cursor(str(tmp_path / "dpkg_log_cursor"), {"a": 1})
    dnf_events.save_cursor(str(tmp_path / "dnf_events_cursor"), {"b": 2})
    windows_cursor = str(tmp_path / windows_update_events.CURSOR_FILE)
    windows_update_events.save_cursor(windows_cursor, {"c": 3})
    apk_events.ApkEvents(str(tmp_path / "apk_events_state")).read({}, 1, 1)
    with patch.object(sudo_refusals, "config_dir", return_value=str(tmp_path)):
        with patch.object(sudo_refusals, "dry_run", return_value=False):
            sudo_refusals._save_state({})
    machine_id._persist_id(str(tmp_path / "MACHINE_ID"), "id")
    log_lines_kept(tmp_path)
    patterns = [
        r"\.TOKEN\.fivenines-tmp\.[a-z0-9_]{8}",
        r"\.last_capture_id\.fivenines-tmp\.[a-z0-9_]{8}",
        r"image_inventory_done\.tmp",
        r"dpkg_log_cursor\.tmp",
        r"dnf_events_cursor\.tmp",
        r"windows_update_events_cursor\.tmp",
        r"apk_events_state\.tmp",
        r"sudo_refusals\.[a-z0-9_]{8}",
        r"\.MACHINE_ID\.fivenines-tmp\.[a-z0-9_]{8}",
        r"log_lines_cursor\.tmp",
    ]
    assert len(seen) == len(patterns)
    for name, pattern in zip(seen, patterns):
        assert re.fullmatch(pattern, name), name


# Value: protects=the capture id round-trips as UTF-8 whatever the locale's
# codec (the ANSI code page on Windows); fails_when=the reader or the writer
# goes back to the locale codec; why_new=the write is now bytes; seam=none;
# no_claim=ids the server sends (ASCII today).
def test_a_capture_id_round_trips_as_utf8(tmp_path):
    path = str(tmp_path / "last_capture_id")
    CaptureCoordinator(path)._persist("cap-\u00e9")
    assert CaptureCoordinator(path)._last_served == "cap-\u00e9"


# --- replace_file ---


# Value: protects=a failed write leaves the previous file whole and no temp
# file; fails_when=the temp file is left, or the file is replaced anyway;
# why_new=the shared helper; seam=os.replace; no_claim=none.
@pytest.mark.parametrize("temp_name", [None, "f.tmp"])
def test_a_failed_replace_keeps_the_file_and_removes_the_temp(
    tmp_path, monkeypatch, temp_name
):
    path = tmp_path / "f"
    path.write_bytes(b"old")

    def refuse(a, b):
        raise OSError(errno.EXDEV, "no")

    monkeypatch.setattr(os, "replace", refuse)
    with pytest.raises(OSError):
        state_file.replace_file(str(path), b"new", temp_name=temp_name)
    assert sorted(os.listdir(tmp_path)) == ["f"]
    assert path.read_bytes() == b"old"


# Value: protects=a descriptor os.fdopen could not take is closed;
# fails_when=the fd is left open; why_new=#389's every-path rule; seam=
# os.fdopen; no_claim=none.
def test_a_failed_fdopen_closes_the_descriptor(tmp_path, monkeypatch):
    closed = []
    real_close = os.close

    def fdopen(fd, *args, **kwargs):
        raise ValueError("no")

    monkeypatch.setattr(os, "fdopen", fdopen)
    monkeypatch.setattr(os, "close", lambda fd: (closed.append(fd), real_close(fd)))
    with pytest.raises(ValueError):
        state_file.replace_file(str(tmp_path / "f"), b"x")
    assert len(closed) == 1
    assert os.listdir(tmp_path) == []


# Value: protects=the file is 0600 whatever the umask, and the replaced
# file's looser mode is not kept; fails_when=the temp file is created under
# the umask; why_new=the helper; seam=none; no_claim=Windows.
@posix_only
@pytest.mark.parametrize("temp_name", [None, "f.tmp"])
def test_the_file_is_owner_only(tmp_path, temp_name):
    path = tmp_path / "f"
    path.write_bytes(b"old")
    path.chmod(0o644)
    old = os.umask(0o022)
    try:
        state_file.replace_file(str(path), b"new", temp_name=temp_name)
    finally:
        os.umask(old)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert path.read_bytes() == b"new"


# Value: protects=a fixed temp name an earlier crash left (a link, a file
# of another mode) is replaced, never written through; fails_when=the
# fixed temp file is opened without O_EXCL (a link followed, a 0644 file
# kept); why_new=the fixed names image_inventory_done.tmp and
# dpkg_log_cursor.tmp (dnf_events_cursor.tmp too); seam=none; no_claim=Windows
# links.
@posix_only
def test_a_leftover_fixed_temp_file_is_never_followed(tmp_path):
    target = tmp_path / "elsewhere"
    target.write_bytes(b"keep")
    os.symlink(target, tmp_path / "f.tmp")
    state_file.replace_file(str(tmp_path / "f"), b"new", temp_name="f.tmp")
    assert target.read_bytes() == b"keep"
    assert (tmp_path / "f").read_bytes() == b"new"
    assert not (tmp_path / "f.tmp").exists()


# Value: protects=the directory fsync is best effort once the file is
# replaced (no O_DIRECTORY, a directory that cannot be opened, a refused
# fsync); fails_when=any of them fails the write; why_new=durable; seam=
# os.open/os.fsync; no_claim=none.
def test_the_directory_fsync_is_best_effort(tmp_path, monkeypatch):
    path = tmp_path / "f"
    monkeypatch.delattr(os, "O_DIRECTORY", raising=False)
    state_file.replace_file(str(path), b"1", durable=True)
    monkeypatch.undo()
    if not hasattr(os, "O_DIRECTORY"):
        return
    real_open = os.open

    def open_no_dir(p, flags, *args):
        if flags & os.O_DIRECTORY:
            raise OSError(errno.EACCES, "no")
        return real_open(p, flags, *args)

    monkeypatch.setattr(os, "open", open_no_dir)
    state_file.replace_file(str(path), b"2", durable=True)
    monkeypatch.undo()
    real_fsync = os.fsync

    def fsync(fd):
        if stat.S_ISDIR(os.fstat(fd).st_mode):
            raise OSError(errno.EINVAL, "no")
        real_fsync(fd)

    monkeypatch.setattr(os, "fsync", fsync)
    state_file.replace_file(str(path), b"3", durable=True)
    assert path.read_bytes() == b"3"


# Value: protects=keep_windows_acl gives the temp file the replaced file's
# DACL before any data is written, on Windows only; fails_when=the DACL is
# copied after the write (the token readable under the directory's ACL in
# between) or on Linux; why_new=the TOKEN swap now renames; seam=is_windows,
# copy_windows_dacl; no_claim=the real ACL (test below, Windows CI).
def test_the_windows_dacl_is_copied_before_the_data(tmp_path, monkeypatch):
    path = tmp_path / "TOKEN"
    path.write_bytes(b"old")
    calls = []

    def copy(source, target):
        calls.append((source, os.path.basename(target), os.path.getsize(target)))

    monkeypatch.setattr(state_file, "copy_windows_dacl", copy)
    monkeypatch.setattr(state_file, "is_windows", lambda: False)
    state_file.replace_file(str(path), b"one", keep_windows_acl=True)
    assert calls == []
    monkeypatch.setattr(state_file, "is_windows", lambda: True)
    state_file.replace_file(str(path), b"two", keep_windows_acl=True)
    assert len(calls) == 1
    assert calls[0][0] == str(path)
    assert calls[0][1].startswith(".TOKEN.fivenines-tmp.")
    assert calls[0][2] == 0
    assert path.read_bytes() == b"two"


# Value: protects=a DACL that cannot be copied stops the write, the old
# TOKEN kept; fails_when=the copy's failure is swallowed and the token
# written under the directory's ACL; why_new=keep_windows_acl; seam=
# copy_windows_dacl; no_claim=none.
def test_a_dacl_that_cannot_be_copied_stops_the_write(tmp_path, monkeypatch):
    path = tmp_path / "TOKEN"
    path.write_bytes(b"old")

    def refuse(source, target):
        raise OSError(5, "SetNamedSecurityInfoW failed")

    monkeypatch.setattr(state_file, "copy_windows_dacl", refuse)
    monkeypatch.setattr(state_file, "is_windows", lambda: True)
    with pytest.raises(OSError):
        state_file.replace_file(str(path), b"new", keep_windows_acl=True)
    assert path.read_bytes() == b"old"
    assert os.listdir(tmp_path) == ["TOKEN"]


class FakeAdvapi:
    """GetNamedSecurityInfoW / GetSecurityDescriptorControl /
    SetNamedSecurityInfoW, recording what was set."""

    def __init__(self, get_rc=0, control=0x1000, control_ok=True, set_rc=0):
        self.get_rc = get_rc
        self.control = control
        self.control_ok = control_ok
        self.set_rc = set_rc
        self.set_calls = []

    def GetNamedSecurityInfoW(self, name, kind, info, owner, group, dacl, sacl, sd):
        assert kind == 1 and info.value == 0x4
        assert owner is None and group is None and sacl is None
        self.source = name.value
        if not self.get_rc:
            dacl._obj.value = 0x1234
            sd._obj.value = 0x5678
        return self.get_rc

    def GetSecurityDescriptorControl(self, sd, control, revision):
        assert sd.value == 0x5678
        control._obj.value = self.control
        return self.control_ok

    def SetNamedSecurityInfoW(self, name, kind, info, owner, group, dacl, sacl):
        assert kind == 1 and owner is None and group is None and sacl is None
        self.set_calls.append((name.value, info.value, dacl.value))
        return self.set_rc


class FakeKernel:
    def __init__(self):
        self.freed = []

    def LocalFree(self, handle):
        self.freed.append(handle.value)


def _with_fakes(advapi, kernel):
    return patch.object(
        ctypes,
        "WinDLL",
        create=True,
        side_effect=lambda name, use_last_error: {
            "advapi32": advapi,
            "kernel32": kernel,
        }[name],
    )


# Value: protects=the copied DACL keeps the source's protection (TOKEN's
# is protected, so the directory's inheritable entries never reach it) and
# the descriptor is freed; fails_when=the protection flag is dropped or
# inverted, or LocalFree is skipped; why_new=copy_windows_dacl; seam=
# ctypes.WinDLL; no_claim=the real API (test below, Windows CI).
@pytest.mark.parametrize(
    "control, flag",
    [(0x1000, 0x80000000), (0x0, 0x20000000)],
    ids=["protected", "inherited"],
)
def test_copy_windows_dacl_keeps_the_protection(control, flag):
    advapi, kernel = FakeAdvapi(control=control), FakeKernel()
    with _with_fakes(advapi, kernel):
        state_file.copy_windows_dacl("C:\\cfg\\TOKEN", "C:\\cfg\\.TOKEN.tmp")
    assert advapi.source == "C:\\cfg\\TOKEN"
    assert advapi.set_calls == [("C:\\cfg\\.TOKEN.tmp", 0x4 | flag, 0x1234)]
    assert kernel.freed == [0x5678]


# Value: protects=a first TOKEN (none to replace) keeps what the directory
# passes on, as a file created in place did; fails_when=a missing source
# fails the first swap; why_new=copy_windows_dacl; seam=ctypes.WinDLL;
# no_claim=none.
def test_copy_windows_dacl_with_no_source_sets_nothing():
    advapi, kernel = FakeAdvapi(get_rc=2), FakeKernel()
    with _with_fakes(advapi, kernel):
        state_file.copy_windows_dacl("C:\\cfg\\TOKEN", "C:\\cfg\\.TOKEN.tmp")
    assert advapi.set_calls == []
    assert kernel.freed == []


# Value: protects=every failure raises OSError (and frees the descriptor
# once it was returned); fails_when=a failure is ignored, or the descriptor
# leaks; why_new=copy_windows_dacl; seam=ctypes.WinDLL; no_claim=none.
@pytest.mark.parametrize(
    "fake, freed",
    [
        (FakeAdvapi(get_rc=5), []),
        (FakeAdvapi(control_ok=False), [0x5678]),
        (FakeAdvapi(set_rc=5), [0x5678]),
    ],
    ids=["get", "control", "set"],
)
def test_copy_windows_dacl_failures_raise(fake, freed):
    kernel = FakeKernel()
    with _with_fakes(fake, kernel), patch.object(
        ctypes, "get_last_error", create=True, return_value=1338
    ):
        with pytest.raises(OSError):
            state_file.copy_windows_dacl("C:\\cfg\\TOKEN", "C:\\cfg\\.TOKEN.tmp")
    assert kernel.freed == freed


# --- Windows, the real ACL ---


def _dacl(path):
    import win32security

    sd = win32security.GetFileSecurity(path, win32security.DACL_SECURITY_INFORMATION)
    control, _ = sd.GetSecurityDescriptorControl()
    dacl = sd.GetSecurityDescriptorDacl()
    sids = sorted(
        win32security.ConvertSidToStringSid(dacl.GetAce(i)[2])
        for i in range(dacl.GetAceCount())
    )
    return bool(control & 0x1000), sids


# Value: protects=a rotated TOKEN keeps the protected ACL the MSI gave it,
# never what the config directory passes on (here BUILTIN\Users, which the
# control write shows a renamed file would take); fails_when=keep_windows_acl
# stops copying the DACL, or copies it without its protection; why_new=the
# swap now renames, which keeps the temp file's own ACL; seam=none (the real
# NTFS ACLs of the runner); no_claim=the MSI's own config directory ACL.
@windows_only
def test_a_replaced_token_keeps_its_protected_acl_on_windows(tmp_path):
    import ntsecuritycon
    import win32api
    import win32security

    users = win32security.ConvertStringSidToSid("S-1-5-32-545")
    me = win32security.GetTokenInformation(
        win32security.OpenProcessToken(
            win32api.GetCurrentProcess(), win32security.TOKEN_QUERY
        ),
        win32security.TokenUser,
    )[0]
    # The directory passes BUILTIN\Users read on to every new file.
    directory = str(tmp_path)
    sd = win32security.GetFileSecurity(
        directory, win32security.DACL_SECURITY_INFORMATION
    )
    dacl = sd.GetSecurityDescriptorDacl()
    dacl.AddAccessAllowedAceEx(
        win32security.ACL_REVISION_DS,
        win32security.OBJECT_INHERIT_ACE | win32security.CONTAINER_INHERIT_ACE,
        ntsecuritycon.FILE_GENERIC_READ,
        users,
    )
    win32security.SetNamedSecurityInfo(
        directory,
        win32security.SE_FILE_OBJECT,
        win32security.DACL_SECURITY_INFORMATION,
        None,
        None,
        dacl,
        None,
    )
    # TOKEN as the MSI writes it: a protected DACL, the account alone here.
    token = os.path.join(directory, "TOKEN")
    with open(token, "wb") as f:
        f.write(b"old")
    own = win32security.ACL()
    own.AddAccessAllowedAce(
        win32security.ACL_REVISION, ntsecuritycon.FILE_ALL_ACCESS, me
    )
    win32security.SetNamedSecurityInfo(
        token,
        win32security.SE_FILE_OBJECT,
        win32security.DACL_SECURITY_INFORMATION
        | win32security.PROTECTED_DACL_SECURITY_INFORMATION,
        None,
        None,
        own,
        None,
    )
    before = _dacl(token)
    assert before == (True, [win32security.ConvertSidToStringSid(me)])

    control = os.path.join(directory, "control")
    with open(control, "wb") as f:
        f.write(b"old")
    win32security.SetNamedSecurityInfo(
        control,
        win32security.SE_FILE_OBJECT,
        win32security.DACL_SECURITY_INFORMATION
        | win32security.PROTECTED_DACL_SECURITY_INFORMATION,
        None,
        None,
        own,
        None,
    )
    state_file.replace_file(control, b"new")
    assert "S-1-5-32-545" in _dacl(control)[1]

    state_file.replace_file(token, b"new", durable=True, keep_windows_acl=True)
    assert _dacl(token) == before
    with open(token, "rb") as f:
        assert f.read() == b"new"


# --- the temp file's creation is bounded -------------------------------------


def _counting_open(error, limit=state_file.TEMP_ATTEMPTS):
    """os.open that always raises `error`, and fails the test past `limit`
    calls (a helper back on mkstemp would otherwise loop up to TMP_MAX on
    Windows, as the CI of #427 did)."""
    calls = []

    def fake_open(path, flags, mode=0o777, *args, **kwargs):
        calls.append(path)
        if len(calls) > limit:
            raise AssertionError(f"os.open called more than {limit} times")
        raise error

    return fake_open, calls


def _suffixes(*names):
    """secrets.token_hex returning `names` in turn."""
    it = iter(names)
    return lambda n: next(it)


# Value: protects=a write the directory refuses fails at once, on every OS;
#   fails_when=the temp file goes back to tempfile.mkstemp, which on Windows
#   retries a PermissionError while the directory exists up to TMP_MAX (2**31
#   there): a TOKEN swap in a config directory the account may not create
#   files in spun the synchronizer thread, the agent's only sender (the
#   Windows CI of #427 hung on test_swap_token_permission_error);
#   why_new=no test refused the temp file's creation; seam=os.open in
#   state_file; no_claim=a real Windows ACL.
@pytest.mark.parametrize("temp_name", [None, "fixed.tmp"])
def test_a_refused_create_fails_the_write_at_once(tmp_path, temp_name):
    fake_open, calls = _counting_open(PermissionError(errno.EACCES, "denied"))
    target = tmp_path / "TOKEN"
    target.write_bytes(b"old")
    with patch.object(state_file.os, "open", fake_open), pytest.raises(PermissionError):
        state_file.replace_file(str(target), b"new", temp_name=temp_name)
    assert len(calls) == 1
    assert target.read_bytes() == b"old"


def test_taken_names_are_tried_a_bounded_number_of_times(tmp_path):
    fake_open, calls = _counting_open(FileExistsError(errno.EEXIST, "exists"))
    names = [f"{i:08x}" for i in range(state_file.TEMP_ATTEMPTS)]
    target = tmp_path / "TOKEN"
    with patch.object(state_file.os, "open", fake_open), patch.object(
        state_file.secrets, "token_hex", _suffixes(*names)
    ), pytest.raises(FileExistsError, match="no free temp file name"):
        state_file.replace_file(str(target), b"new")
    assert [os.path.basename(c) for c in calls] == [
        ".TOKEN.fivenines-tmp." + n for n in names
    ]
    assert not target.exists()


def test_a_taken_name_is_followed_by_another(tmp_path):
    # A real file at the first name: O_EXCL refuses it, it stays as it was,
    # and the next name is used.
    taken = tmp_path / ".TOKEN.fivenines-tmp.aaaaaaaa"
    taken.write_bytes(b"someone else's")
    target = tmp_path / "TOKEN"
    with patch.object(
        state_file.secrets, "token_hex", _suffixes("aaaaaaaa", "bbbbbbbb")
    ):
        state_file.replace_file(str(target), b"new")
    assert target.read_bytes() == b"new"
    assert taken.read_bytes() == b"someone else's"
    assert sorted(os.listdir(tmp_path)) == [taken.name, "TOKEN"]


# Value: protects=the reason the helper does not use tempfile.mkstemp, kept
#   true on every runner; fails_when=CPython stops retrying a PermissionError
#   on Windows (the comment in _create_temp would then be stale) or the helper
#   goes back to mkstemp; why_new=the test above cannot show the loop off
#   Windows; seam=os.name set to "nt" and TMP_MAX lowered for the call;
#   no_claim=a real Windows directory.
def test_mkstemp_would_retry_a_refused_create_on_windows(tmp_path):
    import tempfile

    fake_open, calls = _counting_open(PermissionError(errno.EACCES, "denied"), 50)
    with patch.object(os, "name", "nt"), patch.object(
        tempfile, "TMP_MAX", 50
    ), patch.object(os, "open", fake_open):
        with pytest.raises(FileExistsError):
            tempfile.mkstemp(prefix=".TOKEN.fivenines-tmp.", dir=str(tmp_path))
        assert len(calls) == 50
        del calls[:]
        with pytest.raises(PermissionError):
            state_file.replace_file(str(tmp_path / "TOKEN"), b"new")
        assert len(calls) == 1


def test_nothing_is_replaced_when_the_caller_says_so_at_the_last_moment(tmp_path):
    path = tmp_path / "update_request"
    path.write_bytes(b"old")
    asked = []

    def unless():
        # The new file is whole by then: only the rename is left.
        (temp,) = [one for one in tmp_path.iterdir() if one != path]
        asked.append(temp.read_bytes())
        return True

    assert state_file.replace_file(str(path), b"new", unless=unless) is False
    assert asked == [b"new"]
    assert path.read_bytes() == b"old"
    assert list(tmp_path.iterdir()) == [path]
    assert state_file.replace_file(str(path), b"new", unless=lambda: False) is True
    assert path.read_bytes() == b"new"
