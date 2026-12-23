"""The helper directory's handle checks and handle-relative I/O (WIN.3, E1,
S-A1): the logic over an in-memory Api, the ctypes marshalling over fake
DLLs."""

import ctypes
import struct
import sys
from unittest.mock import patch

import pytest

from fivenines_agent import windows_update_files as files
from tests.windows_update_files_fake import (
    ADMINS,
    AGENT,
    FULL,
    READ_EXECUTE,
    SYSTEM,
    USERS,
    FakeApi,
    Node,
    descriptor,
    sid_bytes,
    trusted_descriptor,
)


# --- The security descriptor ----------------------------------------------------------


def test_parse_security_reads_owner_and_aces():
    owner, aces = files.parse_security(trusted_descriptor())
    assert owner == ADMINS
    assert aces == [(0, FULL, SYSTEM), (0, FULL, ADMINS), (0, READ_EXECUTE, AGENT)]


def test_parse_security_null_dacl_and_other_ace_types():
    assert files.parse_security(descriptor(SYSTEM, None)) == (SYSTEM, None)
    owner, aces = files.parse_security(
        descriptor(SYSTEM, [(5, 0, 0, ""), (1, 0, 2, USERS)])
    )
    assert aces == [(5, None, None), (1, 2, USERS)]


def test_parse_sid_spells_large_authorities():
    raw = struct.pack("<BB", 1, 0) + (2**40 + 5).to_bytes(6, "big")
    assert files.parse_sid(raw, 0) == "S-1-%d" % (2**40 + 5)


@pytest.mark.parametrize(
    "raw",
    [
        b"\0" * 10,  # shorter than a header
        descriptor(SYSTEM, [], self_relative=False),  # absolute
        struct.pack("<BBHIIII", 1, 0, 0x8000, 0, 0, 0, 0),  # no owner
        struct.pack("<BBHIIII", 1, 0, 0x8000, 18, 0, 0, 0),  # owner past the end
        struct.pack("<BBHIIII", 1, 0, 0x8000, 20, 0, 0, 0)
        + bytes([1, 3])
        + b"\0" * 6,  # sub-authorities cut
        struct.pack("<BBHIIII", 1, 0, 0x8000, 20, 0, 0, 0)
        + bytes([1, 16])
        + b"\0" * 70,  # too many
    ],
)
def test_parse_security_refuses_a_broken_owner(raw):
    with pytest.raises(files.Refused) as caught:
        files.parse_security(raw)
    assert caught.value.reason == "security"


def _with_dacl(acl):
    owner = sid_bytes(SYSTEM)
    header = struct.pack("<BBHIIII", 1, 0, 0x8004, 20, 0, 0, 20 + len(owner))
    return header + owner + acl


@pytest.mark.parametrize(
    "acl",
    [
        b"\0" * 4,  # header cut
        struct.pack("<BBHHH", 2, 0, 64, 0, 0),  # size past the end
        struct.pack("<BBHHH", 2, 0, 10, 1, 0) + b"\0\0",  # ACE header cut
        struct.pack("<BBHHH", 2, 0, 12, 1, 0)
        + struct.pack("<BBH", 0, 0, 2),  # ACE too small
        struct.pack("<BBHHH", 2, 0, 12, 1, 0)
        + struct.pack("<BBH", 0, 0, 40),  # ACE past the ACL
        struct.pack("<BBHHH", 2, 0, 20, 1, 0)
        + struct.pack("<BBH", 0, 0, 12)
        + b"\0" * 8,  # allow ACE without a SID
        struct.pack("<BBHHH", 2, 0, 28, 1, 0)
        + struct.pack("<BBHI", 0, 0, 20, 1)
        + bytes([1, 5])
        + b"\0" * 10,  # SID longer than its ACE
    ],
)
def test_parse_security_refuses_a_broken_dacl(acl):
    with pytest.raises(files.Refused):
        files.parse_security(_with_dacl(acl))


# --- The directory, over the in-memory Api ---------------------------------------------


def _open(api, write=False):
    directory = files.HelperDirectory(api, write=write, sleep=lambda _: None)
    directory.open()
    return directory


def test_the_trusted_directory_opens_relative_to_program_data():
    api = FakeApi()
    with files.HelperDirectory(api) as directory:
        assert directory.handle is not None
    opens = api.opens()
    assert opens[0] == ("open_directory", FakeApi.ROOT)
    name, access, share, disposition, options = opens[1][1:]
    assert name == "fivenines_update_helper"
    # Never shared for deletion: it cannot be renamed or replaced while held.
    assert share == files.FILE_SHARE_READ | files.FILE_SHARE_WRITE
    assert disposition == files.FILE_OPEN and options == files.FILE_DIRECTORY_FILE
    assert not access & files.FILE_ADD_FILE
    assert api.handles == {}
    _open(api, write=True)
    assert api.opens()[-1][2] & files.FILE_ADD_FILE


def test_a_missing_directory_is_missing():
    api = FakeApi(helper=False)
    with pytest.raises(files.Missing):
        _open(api)
    assert api.handles == {}


@pytest.mark.parametrize(
    "sd, attributes, reason",
    [
        (trusted_descriptor(), 0x10 | 0x400, "reparse_point"),  # a junction
        (
            descriptor(USERS, [(0, 0, FULL, SYSTEM)]),
            None,
            "owner",
        ),  # a user's directory
        (descriptor(AGENT, [(0, 0, FULL, SYSTEM)]), None, "owner"),  # the agent's own
        (
            descriptor(SYSTEM, [(0, 0, FULL, SYSTEM), (0, 0, 0x2, USERS)]),
            None,
            "write_grant",
        ),
        (
            descriptor(SYSTEM, [(0, 0xB, 0x40000000, USERS)]),
            None,
            "write_grant",
        ),  # inherit-only GENERIC_WRITE
        (descriptor(SYSTEM, None), None, "null_dacl"),
        (descriptor(SYSTEM, [(9, 0, 0, "")]), None, "unknown_ace"),
    ],
)
def test_an_untrusted_directory_is_refused(sd, attributes, reason):
    api = FakeApi(helper=False)
    api.add_directory("fivenines_update_helper", sd, attributes=attributes)
    with pytest.raises(files.Refused) as caught:
        _open(api)
    assert caught.value.reason == reason
    assert api.handles == {}


def test_a_file_at_the_directory_name_is_refused():
    api = FakeApi(helper=False)
    api.root.entries["fivenines_update_helper"] = Node("x", False, trusted_descriptor())
    with pytest.raises(files.Refused) as caught:
        _open(api)
    assert caught.value.reason == "not_a_directory"


def test_a_directory_whose_final_path_moved_is_refused():
    api = FakeApi()
    api.helper.path = "\\\\?\\D:\\elsewhere"
    with pytest.raises(files.Refused) as caught:
        _open(api)
    assert caught.value.reason == "path"
    assert api.handles == {}


def test_a_failed_open_raises_oserror():
    api = FakeApi()
    api.fail["nt_open"] = 0xC0000022
    with pytest.raises(OSError):
        _open(api)
    assert api.handles == {}


def test_read_checks_the_file_on_its_handle():
    api = FakeApi()
    api.add_file("snapshot.json", b"{}")
    directory = _open(api)
    assert directory.read("snapshot.json", 10) == b"{}"
    open_call = api.opens()[-1]
    assert open_call[2] & files.GENERIC_READ
    # Shared for reading and deletion (the helper renames over it), never writing.
    assert open_call[3] == files.FILE_SHARE_READ | files.FILE_SHARE_DELETE
    assert open_call[5] & files.FILE_NON_DIRECTORY_FILE
    directory.close()
    directory.close()
    assert api.handles == {}


@pytest.mark.parametrize(
    "kwargs, reason",
    [
        ({"links": 2}, "hard_link"),
        ({"attributes": 0x80 | 0x400}, "reparse_point"),
        ({"sd": descriptor(USERS, [(0, 0, FULL, SYSTEM)])}, "owner"),
        ({"sd": descriptor(SYSTEM, [(0, 0, 0x10000, AGENT)])}, "write_grant"),  # DELETE
        ({"directory": True}, "not_a_file"),
    ],
)
def test_an_untrusted_file_is_refused_unread(kwargs, reason):
    api = FakeApi()
    api.add_file("snapshot.json", b"{}", **kwargs)
    directory = _open(api)
    with pytest.raises(files.Refused) as caught:
        directory.read("snapshot.json", 10)
    assert caught.value.reason == reason
    assert not [c for c in api.calls if isinstance(c, tuple) and c[0] == "read"]


def test_read_missing_too_large_and_errors():
    api = FakeApi()
    directory = _open(api)
    with pytest.raises(files.Missing):
        directory.read("snapshot.json", 10)
    api.add_file("snapshot.json", b"x" * 11)
    with pytest.raises(files.TooLarge):
        directory.read("snapshot.json", 10)
    # A file that grew between the size check and the read.
    node = api.helper.entries["snapshot.json"]
    original_info = api.info
    api.info = lambda handle: (node.attributes, 1, 3)
    with pytest.raises(files.TooLarge):
        directory.read("snapshot.json", 10)
    api.info = original_info
    api.fail["nt_open"] = 0xC0000022
    with pytest.raises(OSError):
        directory.read("snapshot.json", 10)
    del api.fail["nt_open"]
    api.fail["read"] = OSError(5, "denied")
    node.data = b"ok"
    with pytest.raises(OSError):
        directory.read("snapshot.json", 10)
    assert len(api.handles) == 1  # the directory's only


def test_replace_writes_a_temp_file_then_renames_it():
    api = FakeApi()
    api.add_file("snapshot.json", b"old")
    api.add_file("snapshot.json.tmp", b"orphan of a killed run")
    directory = _open(api, write=True)
    directory.replace("snapshot.json", "snapshot.json.tmp", b"new")
    assert api.file("snapshot.json") == b"new"
    assert api.file("snapshot.json.tmp") is None
    names = [c[1] for c in api.calls if isinstance(c, tuple) and c[0] == "nt_open"]
    assert names[-2:] == ["snapshot.json.tmp", "snapshot.json.tmp"]
    create = api.opens()[-1]
    assert create[3] == 0 and create[4] == files.FILE_CREATE
    assert ("rename", "snapshot.json") in api.calls
    assert api.calls.index("flush") < api.calls.index(("rename", "snapshot.json"))


def test_replace_retries_a_refused_rename_then_fails():
    api = FakeApi()
    directory = _open(api, write=True)
    api.rename_statuses = [0xC0000043]
    directory.replace("snapshot.json", "snapshot.json.tmp", b"new")
    assert api.file("snapshot.json") == b"new"
    api.rename_statuses = [0xC0000043] * files.RENAME_ATTEMPTS
    with pytest.raises(OSError):
        directory.replace("snapshot.json", "snapshot.json.tmp", b"newer")
    assert api.file("snapshot.json") == b"new"
    assert api.file("snapshot.json.tmp") == b"newer"
    assert len(api.handles) == 1


def test_replace_renames_with_posix_semantics():
    api = FakeApi()
    directory = _open(api, write=True)
    directory.replace("snapshot.json", "snapshot.json.tmp", b"new")
    assert api.rename_kinds == [True]


@pytest.mark.parametrize("status", files.RENAME_EX_UNSUPPORTED)
def test_replace_falls_back_to_the_plain_rename_where_posix_is_unsupported(status):
    # Server 2016 has no FileRenameInformationEx: the same attempt renames
    # with FileRenameInformation, and the retries after it keep to it.
    api = FakeApi()
    directory = _open(api, write=True)
    api.rename_statuses = [status]
    directory.replace("snapshot.json", "snapshot.json.tmp", b"new")
    assert api.file("snapshot.json") == b"new"
    assert api.rename_kinds == [True, False]
    api.rename_kinds.clear()
    api.rename_statuses = [status, 0xC0000022]
    directory.replace("snapshot.json", "snapshot.json.tmp", b"newer")
    assert api.file("snapshot.json") == b"newer"
    assert api.rename_kinds == [True, False, False]


def test_a_kill_between_write_and_rename_leaves_only_the_temp_file():
    """R5: a run killed mid-write leaves at most snapshot.json.tmp, never a
    partial snapshot, and the next run deletes it first."""

    class Killed(BaseException):
        pass

    api = FakeApi()
    api.add_file("snapshot.json", b"whole")
    directory = _open(api, write=True)
    api.fail["rename"] = Killed()
    with pytest.raises(Killed):
        directory.replace("snapshot.json", "snapshot.json.tmp", b"new")
    assert api.file("snapshot.json") == b"whole"
    assert api.file("snapshot.json.tmp") == b"new"
    del api.fail["rename"]
    directory.replace("snapshot.json", "snapshot.json.tmp", b"next")
    assert api.file("snapshot.json") == b"next"
    assert api.file("snapshot.json.tmp") is None


def test_delete_of_a_missing_file_is_nothing():
    api = FakeApi()
    _open(api, write=True).delete("snapshot.json.tmp")
    assert api.calls[-1] == (
        "nt_open",
        "snapshot.json.tmp",
        files.DELETE,
        7,
        files.FILE_OPEN,
        files.FILE_DELETE_ON_CLOSE | files.FILE_NON_DIRECTORY_FILE,
    )


def test_close_releases_the_root_when_the_check_fails():
    api = FakeApi()
    api.fail["info"] = OSError(5, "denied")
    with pytest.raises(OSError):
        _open(api)
    assert api.handles == {}


def test_default_sleep_is_time_sleep():
    import time

    assert files.HelperDirectory(FakeApi()).sleep is time.sleep


# --- The ctypes calls, over fake DLLs --------------------------------------------------


class Kernel32:
    def __init__(self):
        self.closed = []
        self.data = b"hello world"
        self.written = b""
        self.read_fail = False
        self.write_zero = False
        self.create_result = 7

    def CreateFileW(self, path, access, share, security, disposition, flags, template):
        self.create = (path, access, share, disposition, flags)
        return self.create_result

    def GetFileInformationByHandle(self, handle, info):
        if handle == 0:
            return 0
        info._obj.Attributes = 0x10
        info._obj.Links = 1
        info._obj.SizeHigh = 1
        info._obj.SizeLow = 2
        return 1

    def GetFinalPathNameByHandleW(self, handle, buffer, size, flags):
        if handle == 0:
            return 0
        buffer.value = "\\\\?\\C:\\ProgramData"
        return len(buffer.value)

    def ReadFile(self, handle, buffer, size, done, overlapped):
        if self.read_fail:
            return 0
        chunk, self.data = self.data[:size], self.data[size:]
        ctypes.memmove(buffer, chunk, len(chunk))
        done._obj.value = len(chunk)
        return 1

    def WriteFile(self, handle, chunk, size, done, overlapped):
        if handle == 0:
            return 0
        if self.write_zero:
            done._obj.value = 0
            return 1
        part = chunk[:4]
        self.written += part
        done._obj.value = len(part)
        return 1

    def FlushFileBuffers(self, handle):
        return handle != 0

    def CloseHandle(self, handle):
        self.closed.append(handle)


class Advapi32:
    def __init__(self, sd):
        self.sd = sd

    def GetKernelObjectSecurity(self, handle, wanted, buffer, size, needed):
        assert wanted == 5
        if handle == 0:
            needed._obj.value = 0
            return 0
        if buffer is None:
            needed._obj.value = len(self.sd)
            return 0
        if handle == 1:
            return 0
        ctypes.memmove(buffer, self.sd, len(self.sd))
        return 1


class Ntdll:
    def __init__(self):
        self.rename = None

    def NtCreateFile(
        self,
        handle,
        access,
        attributes,
        status,
        size,
        file_attributes,
        share,
        disposition,
        options,
        ea,
        ea_size,
    ):
        attrs = attributes._obj
        self.open = (
            attrs.RootDirectory,
            attrs.ObjectName.contents.Buffer,
            attrs.ObjectName.contents.Length,
            access,
            share,
            disposition,
            options,
            attrs.Attributes,
        )
        handle._obj.value = 42
        return -1073741772 if attrs.ObjectName.contents.Buffer == "missing" else 0

    def NtSetInformationFile(self, handle, status, buffer, size, info_class):
        self.rename = (handle, bytes(buffer.raw[:size]), size, info_class)
        return 0


class Shell32:
    def __init__(self, result=0, path="C:\\ProgramData"):
        self.result = result
        self.path = path

    def SHGetKnownFolderPath(self, folder, flags, token, path):
        guid = folder._obj
        assert (guid.Data1, guid.Data2, guid.Data3) == (0x62AB5D82, 0xFDC1, 0x4DC3)
        assert list(guid.Data4) == list(files.FOLDERID_PROGRAM_DATA[3])
        path._obj.value = self.path
        return self.result


class Ole32:
    def __init__(self):
        self.freed = 0

    def CoTaskMemFree(self, pointer):
        self.freed += 1


@pytest.fixture
def dlls():
    found = {
        "kernel32": Kernel32(),
        "advapi32": Advapi32(trusted_descriptor()),
        "ntdll": Ntdll(),
        "shell32": Shell32(),
        "ole32": Ole32(),
    }
    with patch.object(
        ctypes, "WinDLL", create=True, side_effect=lambda name, **_: found[name]
    ), patch.object(ctypes, "get_last_error", create=True, return_value=5):
        yield found


def test_api_program_data_and_open_directory(dlls):
    api = files.Api()
    assert api.program_data() == "C:\\ProgramData"
    assert dlls["ole32"].freed == 1
    dlls["shell32"].result = 1
    with pytest.raises(OSError):
        api.program_data()
    assert dlls["ole32"].freed == 2
    assert api.open_directory("C:\\ProgramData") == 7
    path, access, share, disposition, flags = dlls["kernel32"].create
    assert (
        disposition == files.OPEN_EXISTING and flags == files.FILE_FLAG_BACKUP_SEMANTICS
    )
    dlls["kernel32"].create_result = -1
    with pytest.raises(OSError) as caught:
        api.open_directory("C:\\ProgramData")
    assert caught.value.errno == 5


def test_api_nt_open_passes_a_relative_name_never_following_links(dlls):
    api = files.Api()
    status, handle = api.nt_open(
        9,
        "snapshot.json",
        files.GENERIC_READ,
        1,
        files.FILE_OPEN,
        files.FILE_NON_DIRECTORY_FILE,
    )
    assert (status, handle) == (0, 42)
    root, name, length, access, share, disposition, options, attributes = dlls[
        "ntdll"
    ].open
    assert (root, name, length) == (9, "snapshot.json", 26)
    assert access == files.GENERIC_READ | files.SYNCHRONIZE
    assert (
        options & files.FILE_OPEN_REPARSE_POINT
        and options & files.FILE_SYNCHRONOUS_IO_NONALERT
    )
    assert attributes == files.OBJ_CASE_INSENSITIVE
    status, _ = api.nt_open(9, "missing", 0, 0, files.FILE_OPEN, 0)
    assert status == files.STATUS_OBJECT_NAME_NOT_FOUND


def test_api_info_security_and_final_path(dlls):
    api = files.Api()
    assert api.info(5) == (0x10, 1, (1 << 32) | 2)
    with pytest.raises(OSError):
        api.info(0)
    assert api.security(5) == trusted_descriptor()
    with pytest.raises(OSError):
        api.security(0)
    with pytest.raises(OSError):
        api.security(1)
    assert api.final_path(5) == "\\\\?\\C:\\ProgramData"
    with pytest.raises(OSError):
        api.final_path(0)


def test_api_read_write_flush_rename_close(dlls):
    api = files.Api()
    assert api.read(5, 5) == b"hello"
    assert api.read(5, 100) == b" world"
    dlls["kernel32"].read_fail = True
    with pytest.raises(OSError):
        api.read(5, 1)
    api.write(5, b"0123456789")
    assert dlls["kernel32"].written == b"0123456789"
    with pytest.raises(OSError):
        api.write(0, b"x")
    dlls["kernel32"].write_zero = True
    with pytest.raises(OSError):
        api.write(5, b"x")
    api.flush(5)
    with pytest.raises(OSError):
        api.flush(0)
    assert api.rename(5, 9, "snapshot.json") == 0
    handle, raw, size, info_class = dlls["ntdll"].rename
    # FileRenameInformationEx: REPLACE_IF_EXISTS | POSIX_SEMANTICS, a ULONG.
    assert info_class == files.FILE_RENAME_INFORMATION_EX and size == 20 + 26
    assert struct.unpack_from("<I", raw, 0)[0] == 0x3
    assert struct.unpack_from("<Q", raw, 8)[0] == 9
    assert struct.unpack_from("<I", raw, 16)[0] == 26
    assert raw[20:].decode("utf-16-le") == "snapshot.json"
    assert api.rename(5, 9, "snapshot.json", posix=False) == 0
    handle, raw, size, info_class = dlls["ntdll"].rename
    # FileRenameInformation: ReplaceIfExists, a BOOLEAN.
    assert info_class == files.FILE_RENAME_INFORMATION and size == 20 + 26
    assert raw[0] == 1 and raw[1:4] == b"\0\0\0"
    assert raw[20:].decode("utf-16-le") == "snapshot.json"
    assert api.rename(5, None, "a") == 0
    assert dlls["ntdll"].rename[2] == 24
    api.close(5)
    assert dlls["kernel32"].closed == [5]


def test_api_read_stops_at_end_of_file(dlls):
    dlls["kernel32"].data = b""
    assert files.Api().read(5, 10) == b""


@pytest.mark.skipif(sys.platform != "win32", reason="real NTFS rename")
def test_replace_goes_through_a_reader_holding_the_old_file(tmp_path):
    # The agent's read holds snapshot.json open (reading, sharing reading
    # and deletion) while the helper renames the new one over it: the POSIX
    # rename goes through and the reader keeps reading the old content.
    (tmp_path / "snapshot.json").write_bytes(b"old")
    api = files.Api()
    directory = files.HelperDirectory(api, write=True, sleep=lambda _s: None)
    directory.handle = api.open_directory(str(tmp_path))
    reader = directory._open_file(
        "snapshot.json",
        files.GENERIC_READ | files.READ_CONTROL,
        files.FILE_SHARE_READ | files.FILE_SHARE_DELETE,
        files.FILE_OPEN,
    )
    try:
        directory.replace("snapshot.json", "snapshot.json.tmp", b"new")
        assert api.read(reader, 16) == b"old"
    finally:
        api.close(reader)
        directory.close()
    assert (tmp_path / "snapshot.json").read_bytes() == b"new"
    assert not (tmp_path / "snapshot.json.tmp").exists()
