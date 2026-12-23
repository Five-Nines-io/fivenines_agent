"""An in-memory stand-in for windows_update_files.Api (WIN.3).

A %ProgramData% directory holding nodes (directories and files), each with
its attributes, link count, final path and a self-relative security
descriptor built by `descriptor()`, with NtCreateFile's dispositions and
statuses as the helper directory uses them. Every call is recorded.
"""

import struct

from fivenines_agent import windows_update_files as files


SYSTEM = "S-1-5-18"
ADMINS = "S-1-5-32-544"
USERS = "S-1-5-32-545"
AGENT = "S-1-5-21-1-2-3-1001"

FULL = 0x1F01FF
READ_EXECUTE = 0x1200A9

STATUS_OBJECT_NAME_COLLISION = 0xC0000035


def sid_bytes(sid):
    parts = sid.split("-")
    revision, authority, subs = (
        int(parts[1]),
        int(parts[2]),
        [int(p) for p in parts[3:]],
    )
    return (
        struct.pack("<BB", revision, len(subs))
        + authority.to_bytes(6, "big")
        + b"".join(struct.pack("<I", sub) for sub in subs)
    )


def descriptor(owner, aces, dacl=True, self_relative=True):
    """A self-relative security descriptor: `aces` [(type, flags, mask,
    sid)] (an ACE of another type than 0/1 is written with its type and an
    empty body); `aces` None writes no DACL."""
    owner_raw = sid_bytes(owner)
    body = b""
    for kind, flags, mask, sid in aces or ():
        if kind in (0, 1):
            ace_body = struct.pack("<I", mask) + sid_bytes(sid)
        else:
            ace_body = b"\0" * 12
        body += struct.pack("<BBH", kind, flags, 4 + len(ace_body)) + ace_body
    acl = struct.pack("<BBHHH", 2, 0, 8 + len(body), len(aces or ()), 0) + body
    control = (files.SE_SELF_RELATIVE if self_relative else 0) | (
        files.SE_DACL_PRESENT if dacl and aces is not None else 0
    )
    owner_at = 20
    dacl_at = owner_at + len(owner_raw) if dacl and aces is not None else 0
    header = struct.pack("<BBHIIII", 1, 0, control, owner_at, 0, 0, dacl_at)
    return header + owner_raw + (acl if dacl_at else b"")


def trusted_descriptor(agent=True):
    """The installer's DACL: SYSTEM and Administrators full control, the
    agent's account read and execute."""
    aces = [(0, 3, FULL, SYSTEM), (0, 3, FULL, ADMINS)]
    if agent:
        aces.append((0, 1, READ_EXECUTE, AGENT))
    return descriptor(ADMINS, aces)


class Node:
    def __init__(self, path, directory, sd, data=b"", attributes=None, links=1):
        self.path = path
        self.directory = directory
        self.sd = sd
        self.data = data
        self.attributes = (
            attributes if attributes is not None else (0x10 if directory else 0x80)
        )
        self.links = links
        self.entries = {}


class FakeApi:
    ROOT = "C:\\ProgramData"

    def __init__(self, helper=True, sd=None):
        self.root = Node("\\\\?\\" + self.ROOT, True, trusted_descriptor())
        self.handles = {}
        self.next_handle = 100
        self.calls = []
        self.rename_statuses = []
        self.rename_kinds = []
        self.fail = {}
        if helper:
            self.add_directory("fivenines_update_helper", sd or trusted_descriptor())

    # -- building ----------------------------------------------------------------

    def add_directory(self, name, sd, attributes=None):
        node = Node(self.root.path + "\\" + name, True, sd, attributes=attributes)
        self.root.entries[name.lower()] = node
        return node

    @property
    def helper(self):
        return self.root.entries["fivenines_update_helper"]

    def add_file(self, name, data, sd=None, links=1, attributes=None, directory=False):
        node = Node(
            self.helper.path + "\\" + name,
            directory,
            sd or trusted_descriptor(),
            data,
            attributes=attributes,
            links=links,
        )
        self.helper.entries[name.lower()] = node
        return node

    def file(self, name):
        node = self.helper.entries.get(name.lower())
        return None if node is None else node.data

    # -- the Api ---------------------------------------------------------------------

    def _handle(self, node, parent=None, name=None, delete_on_close=False):
        self.next_handle += 1
        self.handles[self.next_handle] = {
            "node": node,
            "parent": parent,
            "name": name,
            "delete_on_close": delete_on_close,
        }
        return self.next_handle

    def _maybe_fail(self, what):
        error = self.fail.get(what)
        if error is not None:
            raise error

    def program_data(self):
        self.calls.append("program_data")
        self._maybe_fail("program_data")
        return self.ROOT

    def open_directory(self, path):
        self.calls.append(("open_directory", path))
        self._maybe_fail("open_directory")
        assert path == self.ROOT
        return self._handle(self.root)

    def nt_open(self, root, name, access, share, disposition, options):
        self.calls.append(("nt_open", name, access, share, disposition, options))
        if "nt_open" in self.fail:
            return self.fail["nt_open"], None
        parent = self.handles[root]["node"]
        node = parent.entries.get(name.lower())
        if disposition == files.FILE_CREATE:
            if node is not None:
                return STATUS_OBJECT_NAME_COLLISION, None
            node = Node(parent.path + "\\" + name, False, trusted_descriptor())
            parent.entries[name.lower()] = node
            return 0, self._handle(node, parent, name)
        if node is None:
            return files.STATUS_OBJECT_NAME_NOT_FOUND, None
        if options & files.FILE_DIRECTORY_FILE and not node.directory:
            return files.STATUS_NOT_A_DIRECTORY, None
        if options & files.FILE_NON_DIRECTORY_FILE and node.directory:
            return files.STATUS_FILE_IS_A_DIRECTORY, None
        return 0, self._handle(
            node, parent, name, bool(options & files.FILE_DELETE_ON_CLOSE)
        )

    def info(self, handle):
        self.calls.append("info")
        self._maybe_fail("info")
        node = self.handles[handle]["node"]
        return node.attributes, node.links, len(node.data)

    def security(self, handle):
        self.calls.append("security")
        return self.handles[handle]["node"].sd

    def final_path(self, handle):
        self.calls.append("final_path")
        return self.handles[handle]["node"].path

    def read(self, handle, count):
        self.calls.append(("read", count))
        self._maybe_fail("read")
        return self.handles[handle]["node"].data[:count]

    def write(self, handle, data):
        self.calls.append(("write", len(data)))
        self._maybe_fail("write")
        self.handles[handle]["node"].data += data

    def flush(self, handle):
        self.calls.append("flush")

    def rename(self, handle, root, name, posix=True):
        self.calls.append(("rename", name))
        self.rename_kinds.append(posix)
        self._maybe_fail("rename")
        if self.rename_statuses:
            status = self.rename_statuses.pop(0)
            if status:
                return status
        entry = self.handles[handle]
        parent = self.handles[root]["node"]
        del entry["parent"].entries[entry["name"].lower()]
        entry["node"].path = parent.path + "\\" + name
        parent.entries[name.lower()] = entry["node"]
        entry["parent"], entry["name"] = parent, name
        return 0

    def close(self, handle):
        self.calls.append("close")
        entry = self.handles.pop(handle)
        if entry["delete_on_close"]:
            del entry["parent"].entries[entry["name"].lower()]

    def opens(self):
        return [
            c
            for c in self.calls
            if isinstance(c, tuple) and c[0] in ("nt_open", "open_directory")
        ]
