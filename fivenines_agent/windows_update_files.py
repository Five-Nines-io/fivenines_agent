"""The helper directory's files, read and written through handles (WIN.3,
fivenines_server#3247, eng review E1 and S-A1).

Both tiers use this module: the SYSTEM helper writes
`%ProgramData%\\fivenines_update_helper\\snapshot.json`, the agent's account
reads it. Neither ever names a file of that directory by its path: the
directory is opened relative to a handle on `%ProgramData%` without
following a link, checked on that handle (not a reparse point, owned by
SYSTEM or Administrators, no write right for anyone else, its final path
its own), shared for reading and writing but never deletion (it cannot be
renamed or replaced while held), and every file in it is opened relative to
that handle, checked the same way (and one link only). A refusal reads
nothing and writes nothing.

The standard library only (ctypes), so the helper's imports stay what E2
allows. The security descriptor is read raw (GetKernelObjectSecurity) and
parsed here, in Python.
"""

import ctypes
import struct

from fivenines_agent.windows_update_common import HELPER_DIR_NAME, trust_refusal


# --- Win32 and NT constants --------------------------------------------------------

FILE_LIST_DIRECTORY = 0x1
FILE_ADD_FILE = 0x2
FILE_TRAVERSE = 0x20
FILE_READ_ATTRIBUTES = 0x80
DELETE = 0x10000
READ_CONTROL = 0x20000
SYNCHRONIZE = 0x100000
GENERIC_READ = 0x80000000
GENERIC_WRITE = 0x40000000

FILE_SHARE_READ = 1
FILE_SHARE_WRITE = 2
FILE_SHARE_DELETE = 4
OPEN_EXISTING = 3
FILE_FLAG_BACKUP_SEMANTICS = 0x02000000

FILE_OPEN = 1
FILE_CREATE = 2
FILE_DIRECTORY_FILE = 0x1
FILE_SYNCHRONOUS_IO_NONALERT = 0x20
FILE_NON_DIRECTORY_FILE = 0x40
FILE_DELETE_ON_CLOSE = 0x1000
FILE_OPEN_FOR_BACKUP_INTENT = 0x4000
FILE_OPEN_REPARSE_POINT = 0x00200000
OBJ_CASE_INSENSITIVE = 0x40
FILE_ATTRIBUTE_NORMAL = 0x80
FILE_RENAME_INFORMATION = 10
FILE_RENAME_INFORMATION_EX = 65
FILE_RENAME_REPLACE_IF_EXISTS = 0x1
FILE_RENAME_POSIX_SEMANTICS = 0x2

OWNER_SECURITY_INFORMATION = 1
DACL_SECURITY_INFORMATION = 4
SE_DACL_PRESENT = 0x4
SE_SELF_RELATIVE = 0x8000

STATUS_OBJECT_NAME_NOT_FOUND = 0xC0000034
STATUS_OBJECT_PATH_NOT_FOUND = 0xC000003A
STATUS_NOT_A_DIRECTORY = 0xC0000103
STATUS_FILE_IS_A_DIRECTORY = 0xC00000BA
STATUS_INVALID_INFO_CLASS = 0xC0000003
STATUS_NOT_SUPPORTED = 0xC00000BB
# What a Windows without FileRenameInformationEx (Server 2016) answers.
RENAME_EX_UNSUPPORTED = (STATUS_INVALID_INFO_CLASS, STATUS_NOT_SUPPORTED)
ERROR_FILE_NOT_FOUND = 2
ERROR_INSUFFICIENT_BUFFER = 122
INVALID_HANDLE_VALUE = -1

# FOLDERID_ProgramData, {62AB5D82-FDC1-4DC3-A9DD-070D1D495D97}: the path
# from the shell, never from an environment variable a launcher could set.
FOLDERID_PROGRAM_DATA = (
    0x62AB5D82,
    0xFDC1,
    0x4DC3,
    (0xA9, 0xDD, 0x07, 0x0D, 0x1D, 0x49, 0x5D, 0x97),
)

# The rename replaces snapshot.json with POSIX semantics: measured on
# Server 2022 and 2025, it goes through while the agent's read holds the
# old file open (the reader keeps reading the old content), where the plain
# FileRenameInformation fails with STATUS_ACCESS_DENIED. A rename still
# held back (a reader that shares no deletion, or the plain rename where
# the POSIX one is not supported) is tried again this many times.
RENAME_ATTEMPTS = 5
RENAME_PAUSE = 0.2


class Missing(Exception):
    """The directory or the file does not exist."""


class Refused(Exception):
    """The directory or the file fails a trust check; `reason` names it."""

    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


class TooLarge(Exception):
    """The file is over the read's bound."""


def _ntstatus(value):
    return value & 0xFFFFFFFF


# --- The security descriptor, parsed -----------------------------------------------


def parse_sid(raw, offset):
    """The S-R-I-S... spelling of the SID at `offset` of `raw`."""
    if offset + 8 > len(raw):
        raise Refused("security")
    revision, count = raw[offset], raw[offset + 1]
    end = offset + 8 + 4 * count
    if count > 15 or end > len(raw):
        raise Refused("security")
    high, low = struct.unpack_from(">HI", raw, offset + 2)
    authority = high << 32 | low
    subs = struct.unpack_from("<%dI" % count, raw, offset + 8)
    return "S-%d-%d" % (revision, authority) + "".join("-%d" % sub for sub in subs)


def parse_security(raw):
    """(owner SID, [(ace type, mask, SID)]) of a self-relative security
    descriptor; the ACE list is None for a null DACL (none, or not present).
    An ACE of another type than allow or deny carries mask and SID None
    (trust_refusal refuses it)."""
    if len(raw) < 20:
        raise Refused("security")
    _revision, _sbz, control, owner_at, _group, _sacl, dacl_at = struct.unpack_from(
        "<BBHIIII", raw, 0
    )
    if not control & SE_SELF_RELATIVE or not owner_at:
        raise Refused("security")
    owner = parse_sid(raw, owner_at)
    if not control & SE_DACL_PRESENT or not dacl_at:
        return owner, None
    if dacl_at + 8 > len(raw):
        raise Refused("security")
    _acl_revision, _sbz1, acl_size, count, _sbz2 = struct.unpack_from(
        "<BBHHH", raw, dacl_at
    )
    end = dacl_at + acl_size
    if end > len(raw):
        raise Refused("security")
    aces = []
    at = dacl_at + 8
    for _ in range(count):
        if at + 4 > end:
            raise Refused("security")
        kind, _flags, size = struct.unpack_from("<BBH", raw, at)
        if size < 4 or at + size > end:
            raise Refused("security")
        if kind in (0, 1):
            if size < 16:
                raise Refused("security")
            (mask,) = struct.unpack_from("<I", raw, at + 4)
            aces.append((kind, mask, parse_sid(raw[: at + size], at + 8)))
        else:
            aces.append((kind, None, None))
        at += size
    return owner, aces


# --- The ctypes calls ------------------------------------------------------------------


class Api:
    """One Win32 or NT call per method. Errors raise OSError carrying the
    Win32 error or the NTSTATUS, except where a caller tells a status apart
    (`nt_open`, `rename` return it)."""

    def __init__(self):
        from ctypes import wintypes

        self.wintypes = wintypes
        dll = getattr(ctypes, "WinDLL")
        self.kernel32 = dll("kernel32", use_last_error=True)
        self.advapi32 = dll("advapi32", use_last_error=True)
        self.ntdll = dll("ntdll")
        self.shell32 = dll("shell32")
        self.ole32 = dll("ole32")

    def _error(self, what):
        code = getattr(ctypes, "get_last_error")()
        return OSError(code, f"{what} failed: Win32 error {code}")

    def program_data(self):
        """%ProgramData% as the shell knows it."""
        first, second, third, rest = FOLDERID_PROGRAM_DATA

        class GUID(ctypes.Structure):
            _fields_ = [
                ("Data1", ctypes.c_uint32),
                ("Data2", ctypes.c_uint16),
                ("Data3", ctypes.c_uint16),
                ("Data4", ctypes.c_ubyte * 8),
            ]

        folder = GUID(first, second, third, (ctypes.c_ubyte * 8)(*rest))
        path = ctypes.c_wchar_p()
        result = self.shell32.SHGetKnownFolderPath(
            ctypes.byref(folder), 0, None, ctypes.byref(path)
        )
        try:
            if result != 0 or not path.value:
                raise OSError(result, "SHGetKnownFolderPath failed")
            return path.value
        finally:
            self.ole32.CoTaskMemFree(path)

    def open_directory(self, path):
        """A handle on the directory at `path` (links on the way followed,
        as Windows resolves %ProgramData%), shared with everyone."""
        handle = self.kernel32.CreateFileW(
            path,
            FILE_LIST_DIRECTORY | FILE_TRAVERSE | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            None,
        )
        if handle in (None, INVALID_HANDLE_VALUE, 0):
            raise self._error("CreateFileW")
        return handle

    def nt_open(self, root, name, access, share, disposition, options):
        """(NTSTATUS, handle) of `name` opened relative to `root`, never
        following a link (FILE_OPEN_REPARSE_POINT)."""

        class UnicodeString(ctypes.Structure):
            _fields_ = [
                ("Length", ctypes.c_ushort),
                ("MaximumLength", ctypes.c_ushort),
                ("Buffer", ctypes.c_wchar_p),
            ]

        class ObjectAttributes(ctypes.Structure):
            _fields_ = [
                ("Length", ctypes.c_ulong),
                ("RootDirectory", ctypes.c_void_p),
                ("ObjectName", ctypes.POINTER(UnicodeString)),
                ("Attributes", ctypes.c_ulong),
                ("SecurityDescriptor", ctypes.c_void_p),
                ("SecurityQualityOfService", ctypes.c_void_p),
            ]

        class IoStatusBlock(ctypes.Structure):
            _fields_ = [("Status", ctypes.c_void_p), ("Information", ctypes.c_void_p)]

        text = UnicodeString(len(name) * 2, len(name) * 2 + 2, name)
        attributes = ObjectAttributes(
            ctypes.sizeof(ObjectAttributes),
            root,
            ctypes.pointer(text),
            OBJ_CASE_INSENSITIVE,
            None,
            None,
        )
        handle = ctypes.c_void_p()
        status = IoStatusBlock()
        result = self.ntdll.NtCreateFile(
            ctypes.byref(handle),
            access | SYNCHRONIZE,
            ctypes.byref(attributes),
            ctypes.byref(status),
            None,
            FILE_ATTRIBUTE_NORMAL,
            share,
            disposition,
            options
            | FILE_SYNCHRONOUS_IO_NONALERT
            | FILE_OPEN_REPARSE_POINT
            | FILE_OPEN_FOR_BACKUP_INTENT,
            None,
            0,
        )
        return _ntstatus(result), handle.value

    def info(self, handle):
        """(attributes, number of links, size) of the open object."""

        class FileInformation(ctypes.Structure):
            _fields_ = [
                (name, ctypes.c_uint32)
                for name in (
                    "Attributes",
                    "CreationLow",
                    "CreationHigh",
                    "AccessLow",
                    "AccessHigh",
                    "WriteLow",
                    "WriteHigh",
                    "VolumeSerial",
                    "SizeHigh",
                    "SizeLow",
                    "Links",
                    "IndexHigh",
                    "IndexLow",
                )
            ]

        data = FileInformation()
        if not self.kernel32.GetFileInformationByHandle(handle, ctypes.byref(data)):
            raise self._error("GetFileInformationByHandle")
        return data.Attributes, data.Links, (data.SizeHigh << 32) | data.SizeLow

    def security(self, handle):
        """The open object's owner and DACL, a self-relative descriptor."""
        wanted = OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION
        needed = ctypes.c_ulong(0)
        self.advapi32.GetKernelObjectSecurity(
            handle, wanted, None, 0, ctypes.byref(needed)
        )
        if not needed.value:
            raise self._error("GetKernelObjectSecurity")
        buffer = ctypes.create_string_buffer(needed.value)
        if not self.advapi32.GetKernelObjectSecurity(
            handle, wanted, buffer, needed.value, ctypes.byref(needed)
        ):
            raise self._error("GetKernelObjectSecurity")
        return buffer.raw[: needed.value]

    def final_path(self, handle):
        buffer = ctypes.create_unicode_buffer(1024)
        length = self.kernel32.GetFinalPathNameByHandleW(handle, buffer, 1024, 0)
        if not 0 < length < 1024:
            raise self._error("GetFinalPathNameByHandleW")
        return buffer.value

    def read(self, handle, count):
        """At most `count` bytes from the start of the open file."""
        chunks = []
        left = count
        while left > 0:
            buffer = ctypes.create_string_buffer(min(left, 1 << 20))
            done = ctypes.c_ulong(0)
            if not self.kernel32.ReadFile(
                handle, buffer, len(buffer), ctypes.byref(done), None
            ):
                raise self._error("ReadFile")
            if not done.value:
                break
            chunks.append(buffer.raw[: done.value])
            left -= done.value
        return b"".join(chunks)

    def write(self, handle, data):
        view = memoryview(data)
        while view:
            done = ctypes.c_ulong(0)
            chunk = bytes(view[: 1 << 20])
            if not self.kernel32.WriteFile(
                handle, chunk, len(chunk), ctypes.byref(done), None
            ):
                raise self._error("WriteFile")
            if not done.value:
                raise OSError(0, "WriteFile wrote nothing")
            written = done.value
            view = view[written:]

    def flush(self, handle):
        if not self.kernel32.FlushFileBuffers(handle):
            raise self._error("FlushFileBuffers")

    def rename(self, handle, root, name, posix=True):
        """NTSTATUS of renaming the open file to `name` in `root`, replacing
        what is there: FILE_RENAME_INFORMATION_EX with REPLACE_IF_EXISTS
        and POSIX_SEMANTICS (Flags, a ULONG at 0) when `posix`, else
        FILE_RENAME_INFORMATION (ReplaceIfExists, a BOOLEAN at 0). Both on
        x64: RootDirectory at 8, FileNameLength at 16, FileName at 20."""
        encoded = name.encode("utf-16-le")
        size = max(24, 20 + len(encoded))
        buffer = ctypes.create_string_buffer(size)
        if posix:
            flags = FILE_RENAME_REPLACE_IF_EXISTS | FILE_RENAME_POSIX_SEMANTICS
            struct.pack_into("<I", buffer, 0, flags)
            info_class = FILE_RENAME_INFORMATION_EX
        else:
            struct.pack_into("<B", buffer, 0, 1)
            info_class = FILE_RENAME_INFORMATION
        struct.pack_into("<Q", buffer, 8, root or 0)
        struct.pack_into("<I", buffer, 16, len(encoded))
        end = 20 + len(encoded)
        buffer[20:end] = encoded

        class IoStatusBlock(ctypes.Structure):
            _fields_ = [("Status", ctypes.c_void_p), ("Information", ctypes.c_void_p)]

        status = IoStatusBlock()
        result = self.ntdll.NtSetInformationFile(
            handle, ctypes.byref(status), buffer, size, info_class
        )
        return _ntstatus(result)

    def close(self, handle):
        self.kernel32.CloseHandle(handle)


# --- The directory -----------------------------------------------------------------------


class HelperDirectory:
    """The helper's directory, held open and checked. Use as a context
    manager; `open()` raises Missing or Refused (or OSError when a call
    fails), and a refused or missing directory holds no handle after."""

    def __init__(self, api, write=False, sleep=None):
        self.api = api
        self.write = write
        self.handle = None
        if sleep is None:
            import time

            sleep = time.sleep
        self.sleep = sleep

    def __enter__(self):
        self.open()
        return self

    def __exit__(self, *_):
        self.close()

    def close(self):
        if self.handle is not None:
            self.api.close(self.handle)
            self.handle = None

    def _check(self, handle, directory):
        attributes, links, size = self.api.info(handle)
        owner, aces = parse_security(self.api.security(handle))
        refusal = trust_refusal(attributes, owner, aces, directory, links)
        if refusal:
            raise Refused(refusal)
        return size

    def open(self):
        api = self.api
        root = api.open_directory(api.program_data())
        try:
            access = (
                FILE_LIST_DIRECTORY
                | FILE_TRAVERSE
                | FILE_READ_ATTRIBUTES
                | READ_CONTROL
            )
            if self.write:
                access |= FILE_ADD_FILE
            status, handle = api.nt_open(
                root,
                HELPER_DIR_NAME,
                access,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                FILE_OPEN,
                FILE_DIRECTORY_FILE,
            )
            if status in (STATUS_OBJECT_NAME_NOT_FOUND, STATUS_OBJECT_PATH_NOT_FOUND):
                raise Missing(HELPER_DIR_NAME)
            if status == STATUS_NOT_A_DIRECTORY:
                raise Refused("not_a_directory")
            if status & 0x80000000:
                raise OSError(status, f"NtCreateFile 0x{status:08X}")
            try:
                self._check(handle, True)
                expected = api.final_path(root).rstrip("\\") + "\\" + HELPER_DIR_NAME
                if api.final_path(handle).lower() != expected.lower():
                    raise Refused("path")
            except BaseException:
                api.close(handle)
                raise
            self.handle = handle
        finally:
            api.close(root)

    def _open_file(self, name, access, share, disposition, options=0):
        status, handle = self.api.nt_open(
            self.handle,
            name,
            access,
            share,
            disposition,
            options | FILE_NON_DIRECTORY_FILE,
        )
        if status in (STATUS_OBJECT_NAME_NOT_FOUND, STATUS_OBJECT_PATH_NOT_FOUND):
            raise Missing(name)
        if status == STATUS_FILE_IS_A_DIRECTORY:
            raise Refused("not_a_file")
        if status & 0x80000000:
            raise OSError(status, f"NtCreateFile 0x{status:08X}")
        return handle

    def read(self, name, max_bytes):
        """The bytes of `name`, checked like the directory and one link
        only; shared for reading and deletion, so the helper can rename a
        new snapshot over it meanwhile (this read keeps the old one whole),
        never for writing. Missing, Refused, TooLarge or OSError."""
        handle = self._open_file(
            name,
            GENERIC_READ | READ_CONTROL,
            FILE_SHARE_READ | FILE_SHARE_DELETE,
            FILE_OPEN,
        )
        try:
            if self._check(handle, False) > max_bytes:
                raise TooLarge(name)
            data = self.api.read(handle, max_bytes + 1)
            if len(data) > max_bytes:
                raise TooLarge(name)
            return data
        finally:
            self.api.close(handle)

    def delete(self, name):
        """Delete `name` (a link itself, never what it names); nothing when
        there is none."""
        try:
            handle = self._open_file(
                name,
                DELETE,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                FILE_OPEN,
                FILE_DELETE_ON_CLOSE,
            )
        except Missing:
            return
        self.api.close(handle)

    def replace(self, name, temp_name, data):
        """Write `data` to `temp_name`, a name this run makes (what an
        earlier run killed before its rename left there is deleted first),
        flushed, then renamed over `name`, all relative to the held handle:
        a reader sees the old file or the new one whole, never a part."""
        self.delete(temp_name)
        handle = self._open_file(temp_name, GENERIC_WRITE | DELETE, 0, FILE_CREATE)
        try:
            self.api.write(handle, data)
            self.api.flush(handle)
            posix = True
            for attempt in range(RENAME_ATTEMPTS):
                status = self.api.rename(handle, self.handle, name, posix)
                if posix and status in RENAME_EX_UNSUPPORTED:
                    posix = False
                    status = self.api.rename(handle, self.handle, name, posix)
                if not status & 0x80000000:
                    return
                if attempt + 1 < RENAME_ATTEMPTS:
                    self.sleep(RENAME_PAUSE)
            raise OSError(status, f"rename 0x{status:08X}")
        finally:
            self.api.close(handle)
