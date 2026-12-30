"""Writing a config-dir state file: whole or not at all, owner-only.

Every file the agent writes in its config directory (TOKEN, MACHINE_ID,
last_capture_id, image_inventory_done, sudo_refusals, dpkg_log_cursor,
dnf_events_cursor, windows_update_events_cursor, apk_events_state,
log_lines_cursor, update_request, progress, acked) goes through
`replace_file`:

- the data is written to a temp file in the SAME directory, created for this
  write (0600 from creation), then `os.replace`d onto the file, so a crash, a
  kill or a full disk mid-write leaves the previous file whole, never a
  truncated one (#394: an in-place TOKEN write cut short cost the host its
  identity at the next restart);
- the descriptor is closed on every path, and a refused fchmod (an SELinux
  module older than 1.4 grants no setattr, a file system that refuses chmod)
  is harmless, since the temp file was created owner-only (#389: the
  descriptor leaked and the write failed);
- `durable` fsyncs the data before the rename and the directory after it,
  for a file whose loss costs the host its identity (TOKEN, MACHINE_ID);
- `keep_windows_acl` gives the temp file the DACL of the file it replaces
  before any data is written (Windows only): the MSI writes TOKEN with a
  protected ACL of its own, and a renamed file keeps the ACL it was created
  with, so without it a rotated TOKEN would take whatever the directory
  passes on.

The temp file's name is the caller's: `temp_name` for a fixed one
(`image_inventory_done.tmp`, `dpkg_log_cursor.tmp`,
`dnf_events_cursor.tmp`, `apk_events_state.tmp`,
`windows_update_events_cursor.tmp`, `log_lines_cursor.tmp`), else
`<temp_prefix>XXXXXXXX` (8 random hex digits), by default `.<name>.fivenines-tmp.XXXXXXXX`. The
uninstallers remove exactly those names (USER_CONFIG_FILES and the cleanup
globs in fivenines_setup.sh and fivenines_uninstall_user.sh), so a new
caller adds its name there too. windows_update_events_cursor and its temp
file are on Windows only, where no uninstaller lists the files of the config
directory.
"""

import contextlib
import errno
import os
import secrets

from fivenines_agent.env import is_windows, restrict_to_owner

# What names the default temp files: the agent's own namespace, which the
# uninstallers' cleanup globs match and nothing another program writes.
TEMP_TAG = "fivenines-tmp"

# How many random temp file names are tried before a write fails.
TEMP_ATTEMPTS = 16

# advapi32 constants (winnt.h, accctrl.h).
_SE_FILE_OBJECT = 1
_DACL_SECURITY_INFORMATION = 0x00000004
_PROTECTED_DACL_SECURITY_INFORMATION = 0x80000000
_UNPROTECTED_DACL_SECURITY_INFORMATION = 0x20000000
_SE_DACL_PROTECTED = 0x1000
_ERROR_FILE_NOT_FOUND = 2


def default_temp_prefix(path):
    """`.<name>.fivenines-tmp.`, the shape the uninstallers remove."""
    return f".{os.path.basename(path)}.{TEMP_TAG}."


def replace_file(
    path,
    data,
    temp_name=None,
    temp_prefix=None,
    durable=False,
    keep_windows_acl=False,
    unless=None,
):
    """Replace `path` with `data` (bytes) through a temp file; raises OSError
    (the previous file left as it was, the temp file removed) when the write
    fails. See the module docstring. `unless` is asked right before the file is
    replaced: when it answers true nothing is, and this returns False."""
    # Resolved: a directory made absolute lexically would let a `..`
    # after a symbolic link would put the temp file elsewhere than the kernel
    # resolves `path`, and os.replace would fail (or cross file systems).
    directory = os.path.realpath(os.path.dirname(path) or ".")
    fd, tmp_path = _create_temp(directory, path, temp_name, temp_prefix)
    try:
        try:
            f = os.fdopen(fd, "wb")
        except BaseException:
            with contextlib.suppress(OSError):
                os.close(fd)
            raise
        with f:
            # Created 0600 already: this only matters under a umask that took
            # an owner bit away, and a refused fchmod changes nothing.
            with contextlib.suppress(OSError):
                restrict_to_owner(f.fileno())
            if keep_windows_acl and is_windows():
                copy_windows_dacl(path, tmp_path)
            f.write(data)
            if durable:
                f.flush()
                os.fsync(f.fileno())
        if unless is not None and unless():
            os.unlink(tmp_path)
            return False
        os.replace(tmp_path, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp_path)
        raise
    if durable:
        _sync_directory(directory)
    return True


def _create_temp(directory, path, temp_name, temp_prefix):
    """A new owner-only temp file in `directory`: (fd, path)."""
    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_BINARY", 0)
    )
    if temp_name is None:
        # Not tempfile.mkstemp: on Windows it retries a PermissionError while
        # the directory exists, up to TMP_MAX (2**31 there), so an account
        # that may not create files in its config directory spun the calling
        # thread instead of failing the write. Only a name already taken is
        # retried here, a bounded number of times; any other error, a
        # PermissionError included, fails the write at once. 8 hex digits:
        # the shape the uninstallers' `????????` globs remove.
        prefix = temp_prefix or default_temp_prefix(path)
        for _ in range(TEMP_ATTEMPTS):
            tmp_path = os.path.join(directory, prefix + secrets.token_hex(4))
            try:
                return os.open(tmp_path, flags, 0o600), tmp_path
            except FileExistsError:
                continue
        raise FileExistsError(
            errno.EEXIST,
            f"no free temp file name after {TEMP_ATTEMPTS} attempts",
            os.path.join(directory, prefix),
        )
    # A fixed name: whatever an earlier write left there (a crash between
    # its create and its rename) is removed, so the file is always created
    # by this write, 0600, and never a link followed (O_EXCL).
    tmp_path = os.path.join(directory, temp_name)
    with contextlib.suppress(FileNotFoundError):
        os.unlink(tmp_path)
    return os.open(tmp_path, flags, 0o600), tmp_path


def _sync_directory(directory):
    """fsync the directory, so the rename itself survives a power loss.
    Best effort: the file is already replaced, and some file systems refuse
    a directory fsync (Windows cannot open one at all)."""
    if not hasattr(os, "O_DIRECTORY"):
        return
    try:
        fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
    except OSError:
        return
    try:
        with contextlib.suppress(OSError):
            os.fsync(fd)
    finally:
        os.close(fd)


def copy_windows_dacl(source, target):
    """Give `target` the DACL of `source`, protected when it is (Windows).
    Nothing to copy when `source` does not exist yet: `target` keeps what the
    directory passes on, as a file created in place would. Raises OSError
    when the DACL cannot be read or set, so nothing is written under an
    access the replaced file did not have."""
    import ctypes
    from ctypes import wintypes

    advapi = getattr(ctypes, "WinDLL")("advapi32", use_last_error=True)
    kernel = getattr(ctypes, "WinDLL")("kernel32", use_last_error=True)
    dacl = ctypes.c_void_p()
    descriptor = ctypes.c_void_p()
    rc = advapi.GetNamedSecurityInfoW(
        ctypes.c_wchar_p(source),
        _SE_FILE_OBJECT,
        wintypes.DWORD(_DACL_SECURITY_INFORMATION),
        None,
        None,
        ctypes.byref(dacl),
        None,
        ctypes.byref(descriptor),
    )
    if rc == _ERROR_FILE_NOT_FOUND:
        return
    if rc:
        raise OSError(rc, f"GetNamedSecurityInfoW failed on {source}")
    try:
        control = wintypes.WORD()
        revision = wintypes.DWORD()
        if not advapi.GetSecurityDescriptorControl(
            descriptor, ctypes.byref(control), ctypes.byref(revision)
        ):
            raise OSError(ctypes.get_last_error(), "GetSecurityDescriptorControl")
        if control.value & _SE_DACL_PROTECTED:
            inheritance = _PROTECTED_DACL_SECURITY_INFORMATION
        else:
            inheritance = _UNPROTECTED_DACL_SECURITY_INFORMATION
        rc = advapi.SetNamedSecurityInfoW(
            ctypes.c_wchar_p(target),
            _SE_FILE_OBJECT,
            wintypes.DWORD(_DACL_SECURITY_INFORMATION | inheritance),
            None,
            None,
            dacl,
            None,
        )
        if rc:
            raise OSError(rc, f"SetNamedSecurityInfoW failed on {target}")
    finally:
        kernel.LocalFree(descriptor)
