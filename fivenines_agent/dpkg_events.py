"""dpkg change events, apt_state step 3 (agent #351, epic fivenines_server#2705).

Every package change dpkg made, timed: what /var/log/dpkg.log and its rotated
files (dpkg.log.1, dpkg.log.N.gz) record, read as the agent's user (the log is
0644 root), shipped under `dpkg_events` in the apt_state payload. history.log
is never read: its Requested-By and Commandline name people and commands.

A dpkg.log line is `YYYY-MM-DD HH:MM:SS <word> ...` in the host's LOCAL time,
without an offset. Each line is converted to UTC with /etc/localtime's rules
(the file dpkg's own localtime() reads; none is UTC, as in glibc), DST
included: in the hour a fall-back repeats, a time that would go back before
the previous line's is read in the second pass of that hour, so a log that
crosses the change keeps its order. A lone line in the repeated hour, with no
earlier line of the same pass, is read as the first pass (nothing in the log
tells them apart), and a zone changed since a line was written converts it
with the new rules.

An event is one `install`, `upgrade`, `remove` or `purge` line; `status`,
`configure`, `trigproc` and `conffile` lines are not changes. A transaction
groups the dpkg runs one apt command makes: a `startup` line opens a new one
when it comes more than TRANSACTION_GAP seconds after the line before it,
else the run joins the current one (apt runs dpkg several times back to back;
a debconf prompt inside one run never splits it). Its id is the UTC time of
its first line. A package another one replaced whole ("disappears") leaves
only a status line and is not reported.

The cursor is the agent's own: `<config_dir>/dpkg_log_cursor` (owner-only,
written through a temp file and os.replace) holds the file it stopped in (its
device, inode and the sha256 of its first line), the byte offset past the
last line read, the UTC time of that line and the open transaction. It is
written only once the server says it stored the events (`acknowledged`:
a 200 whose JSON object reads {"status": "ok", "dpkg_events": "stored"}, which
only a server that stores them sends; any other answer, an "ignored" one or
a server that predates the events included, leaves the cursor, and the same
events are read again, under the same keys). The next read
resumes there when that file is still listed (dpkg.log, or dpkg.log.1 after a
rotation: a rename keeps the inode); otherwise (compressed meanwhile, lost,
copytruncate) it reads every file again and keeps the lines from the cursor's
time on, and with no cursor at all (the first run, a reinstall, a deleted
config dir) the last BACKFILL seconds (7 days). Either way an event older
than 7 days is never sent. Each event carries `key`, the sha256 of the
line's timestamp as logged (local time, never the converted one: a zone
changed between two reads must not mint a new key), dpkg's action word, the
package as logged (`name:arch`) and the two versions as logged, so a line
read twice has one key: the server inserts ignoring duplicates.

A read sends at most MAX_EVENTS events and MAX_EVENTS_BYTES of their JSON
(the server caps the /apt_state body), the oldest first, and the cursor
stops after the last one sent: `truncated` says the rest follows in the next
posts, which the worker sends 10 minutes apart until it is drained.
"""

import gzip
import hashlib
import io
import json
import os
import re
import stat
from collections import deque
from datetime import datetime, timezone
from zoneinfo import ZoneInfo

from fivenines_agent.debug import log
from fivenines_agent.scrub import scrub_str
from fivenines_agent.state_file import replace_file

CURSOR_FILE = "dpkg_log_cursor"
# What the server answers once it stored the events: the only answer that
# moves the cursor.
ACK_FIELD = "dpkg_events"
ACK_VALUE = "stored"
CURSOR_VERSION = 1
# The first run (no cursor) reads this far back; no event older is sent.
BACKFILL = 7 * 86400
# Events a payload carries at most; the cursor stops after the last one.
MAX_EVENTS = 5000
# ... and at most this many bytes of their JSON, as the synchronizer
# serializes it (json.dumps, ", " between events). An event is ~245 bytes
# on real logs (5,000: ~1.23 MB), ~1,050 with every field at its cap: this
# bounds what the events add to the /apt_state body whatever their fields.
MAX_EVENTS_BYTES = 1_500_000
# --dry-run prints the events of the last transactions only.
DRY_RUN_TRANSACTIONS = 5
# A dpkg run starting more than this after the line before it opens a new
# transaction.
TRANSACTION_GAP = 120
# Rotated files considered (logrotate keeps 12 by default).
MAX_ROTATED = 64
# One log file, decompressed: past this the read fails (never a short read).
LOG_MAX_BYTES = 64 * 1024 * 1024
# A dpkg.log line is short; a longer one is not dpkg's and is skipped.
LINE_MAX = 4096
CURSOR_MAX_BYTES = 4096
ZONE_MAX_BYTES = 1024 * 1024
# A rotated file last written before the read's floor minus this cannot hold
# a line at or after it.
MTIME_SLACK = 86400
FIELD_MAX = 256
ARCH_MAX = 64

CHANGE_ACTIONS = ("install", "upgrade", "remove", "purge")
NONE = "<none>"

_STAMP = re.compile(rb"(\d{4})-(\d{2})-(\d{2}) (\d{2}):(\d{2}):(\d{2}) ")
_HEAD = re.compile(r"[0-9a-f]{64}")


class Unreadable(Exception):
    """The log cannot be read this time: `dpkg_events` is null."""

    def __init__(self, reason, level="error"):
        super().__init__(reason)
        self.reason = reason
        self.level = level


def _iso(epoch):
    return datetime.fromtimestamp(epoch, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def acknowledged(response):
    """True when the server's answer says it stored the dpkg events."""
    return (
        isinstance(response, dict)
        and response.get("status") == "ok"
        and response.get(ACK_FIELD) == ACK_VALUE
    )


def event_key(logged, action, package, old, new):
    """The idempotency key: sha256 (hex) of the line's timestamp as logged
    (`YYYY-MM-DD HH:MM:SS`, local time), dpkg's action word, the package as
    logged and both versions as logged (`<none>` included), joined by
    newlines."""
    text = "\n".join((logged, action, package, old, new))
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _scrub(value, max_len=FIELD_MAX):
    if value is None:
        return None
    value = scrub_str(value, max_len)
    return value if value else None


def _version(word):
    return None if word == NONE else word


def _upgrade_action(old, new):
    """dpkg logs a downgrade and a reinstall as `upgrade`."""
    # Lazy: apt_state imports this module.
    from fivenines_agent.apt_state import compare_versions

    if old is None or new is None:
        return "upgrade"
    order = compare_versions(old, new)
    if order < 0:
        return "upgrade"
    if order > 0:
        return "downgrade"
    return "reinstall"


def make_event(logged, epoch, transaction, action, package, old, new):
    time_iso = _iso(epoch)
    name, _sep, arch = package.partition(":")
    old_v, new_v = _version(old), _version(new)
    if action == "install":
        kind, frm, to = "install", None, new_v
    elif action == "upgrade":
        kind, frm, to = _upgrade_action(old_v, new_v), old_v, new_v
    else:
        kind, frm, to = action, old_v, None
    return {
        "key": event_key(logged, action, package, old, new),
        "time": time_iso,
        "transaction": _iso(transaction),
        "action": kind,
        "name": _scrub(name),
        "arch": _scrub(arch or None, ARCH_MAX),
        "from": _scrub(frm),
        "to": _scrub(to),
    }


# --- Time ---------------------------------------------------------------------


def load_zone(path):
    """/etc/localtime's rules; UTC when there is none (glibc's default)."""
    try:
        # O_NONBLOCK: open() on a FIFO would wait for a writer.
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))
    except FileNotFoundError:
        return timezone.utc
    except OSError:
        raise Unreadable("timezone_unreadable")
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise Unreadable("timezone_unreadable")
        data = os.read(fd, ZONE_MAX_BYTES + 1)
    finally:
        os.close(fd)
    if len(data) > ZONE_MAX_BYTES:
        raise Unreadable("timezone_unreadable")
    try:
        return ZoneInfo.from_file(io.BytesIO(data))
    except Exception:
        # ValueError, struct.error (a cut TZif), ...: whatever the parser
        # raises, the zone is unreadable.
        raise Unreadable("timezone_unreadable")


def to_utc(zone, local, prev):
    """Epoch seconds of a naive local time; in a repeated hour, the second
    pass when the first would go back before the previous line (prev)."""
    first = int(local.replace(tzinfo=zone).timestamp())
    if prev is not None and first < prev:
        second = int(local.replace(tzinfo=zone, fold=1).timestamp())
        if second >= prev:
            return second
    return first


# --- Files --------------------------------------------------------------------


class _LogFile:
    def __init__(self, name, compressed, handle, st):
        self.name = name
        self.compressed = compressed
        self.handle = handle
        self.st = st

    @property
    def identity(self):
        return (self.st.st_dev, self.st.st_ino)

    def stream(self):
        """A binary stream of the file's text from its start."""
        self.handle.seek(0)
        if self.compressed:
            return gzip.GzipFile(fileobj=self.handle, mode="rb")
        return self.handle

    def head(self):
        """sha256 of the first line, None without a whole one."""
        line = self.stream().readline(LINE_MAX + 1)
        if not line.endswith(b"\n"):
            return None
        return hashlib.sha256(line).hexdigest()


def _names(log_path):
    """The log's file names, oldest first: dpkg.log.N[.gz] then dpkg.log.
    None when the directory does not exist."""
    directory, base = os.path.split(log_path)
    try:
        listing = os.listdir(directory)
    except FileNotFoundError:
        return None
    except OSError:
        raise Unreadable("unreadable")
    pattern = re.compile(re.escape(base) + r"\.([1-9][0-9]{0,3})(\.gz)?")
    rotated = {}
    for name in listing:
        match = pattern.fullmatch(name)
        if match is None:
            continue
        number, compressed = int(match.group(1)), bool(match.group(2))
        # Mid-compression both exist: the plain one is whole.
        if number not in rotated or not compressed:
            rotated[number] = compressed
    names = []
    for number in sorted(rotated)[:MAX_ROTATED][::-1]:
        names.append(
            (f"{base}.{number}" + (".gz" if rotated[number] else ""), rotated[number])
        )
    if base in listing:
        names.append((base, False))
    return names


def _identities(log_path):
    """{name: (dev, ino)} of the log's files as listed now."""
    directory = os.path.dirname(log_path)
    found = {}
    for name, _compressed in _names(log_path) or []:
        try:
            st = os.stat(os.path.join(directory, name))
        except OSError:
            continue
        found[name] = (st.st_dev, st.st_ino)
    return found


def open_logs(log_path):
    """The log's files, opened, oldest first ([] when there is none)."""
    return open_files(os.path.dirname(log_path), _names(log_path) or [])


def open_files(directory, names):
    """Each (name, compressed) of names in directory, opened in that order:
    regular files only, never blocking on a FIFO, a plain one over
    LOG_MAX_BYTES refused by its size; a name gone since the listing is
    left out (the identity check after the read sees it)."""
    logs = []
    try:
        for name, compressed in names:
            path = os.path.join(directory, name)
            try:
                # O_NONBLOCK: open() on a FIFO would wait for a writer.
                fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))
            except FileNotFoundError:
                # Rotated away since the listing: the identity check after
                # the read sees it.
                continue
            except OSError:
                raise Unreadable("unreadable")
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                os.close(fd)
                raise Unreadable("not_a_file")
            if not compressed and st.st_size > LOG_MAX_BYTES:
                # Known before reading it (a .gz's size is known only read).
                os.close(fd)
                raise Unreadable("too_large")
            handle = os.fdopen(fd, "rb")
            logs.append(_LogFile(name, compressed, handle, st))
    except BaseException:
        close_logs(logs)
        raise
    return logs


def close_logs(logs):
    for log_file in logs:
        log_file.handle.close()


def lines(stream, start):
    """(begin, end, line) of each whole line from byte offset start, the line
    without its newline, None for a line longer than LINE_MAX. A last line
    without its newline (being written) is not returned."""
    if start:
        stream.seek(start)
    pos = start
    while True:
        line = stream.readline(LINE_MAX + 1)
        if not line:
            return
        end = pos + len(line)
        if end > LOG_MAX_BYTES:
            raise Unreadable("too_large")
        if line.endswith(b"\n"):
            yield pos, end, line[:-1]
            pos = end
            continue
        if len(line) <= LINE_MAX:
            return
        while True:
            chunk = stream.readline(LINE_MAX + 1)
            if not chunk:
                return
            end += len(chunk)
            if end > LOG_MAX_BYTES:
                raise Unreadable("too_large")
            if chunk.endswith(b"\n"):
                break
        yield pos, end, None
        pos = end


def parse_line(line):
    """(naive local datetime, words, the timestamp as logged) of a dpkg.log
    line, None otherwise."""
    if line is None:
        return None
    match = _STAMP.match(line)
    if match is None:
        return None
    try:
        local = datetime(*(int(g) for g in match.groups()))
    except ValueError:
        return None
    rest = match.end()
    words = line[rest:].decode("utf-8", "replace").split()
    if not words:
        return None
    return local, words, line[: rest - 1].decode("ascii")


# --- The cursor ---------------------------------------------------------------


def _is_count(value):
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def valid_cursor(cursor):
    if not isinstance(cursor, dict) or cursor.get("version") != CURSOR_VERSION:
        return False
    for field in ("dev", "ino", "offset"):
        if not _is_count(cursor.get(field)):
            return False
    # Both null when the reads so far found no dated line, never one alone.
    if (cursor.get("time") is None) != (cursor.get("transaction") is None):
        return False
    for field in ("time", "transaction"):
        if cursor.get(field) is not None and not _is_count(cursor.get(field)):
            return False
    # Null when the file's first line is longer than LINE_MAX.
    head = cursor.get("head")
    return head is None or (isinstance(head, str) and _HEAD.fullmatch(head) is not None)


def load_cursor(path):
    """The cursor an earlier read left, None when there is none or it cannot
    be read as the agent wrote it (the read then backfills; the keys keep it
    from duplicating events)."""
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))
    except FileNotFoundError:
        return None
    except OSError as e:
        log(f"dpkg_events: cannot open the cursor: {e.strerror}", "error")
        return None
    try:
        # open() did not block on a FIFO (O_NONBLOCK), read() would.
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            log("dpkg_events: the cursor is not a regular file", "error")
            return None
        raw = os.read(fd, CURSOR_MAX_BYTES + 1)
    finally:
        os.close(fd)
    try:
        cursor = json.loads(raw) if len(raw) <= CURSOR_MAX_BYTES else None
    except ValueError:
        cursor = None
    if not valid_cursor(cursor):
        log("dpkg_events: ignoring an unreadable cursor", "error")
        return None
    return cursor


def save_cursor(path, cursor):
    """Owner-only, through `dpkg_log_cursor.tmp` (the name the uninstallers
    remove) then os.replace: no torn cursor. Raises OSError."""
    replace_file(
        path,
        json.dumps(cursor, sort_keys=True).encode("ascii"),
        temp_name=os.path.basename(path) + ".tmp",
    )


def _cursor(log_file, offset, prev, transaction):
    return {
        "version": CURSOR_VERSION,
        "dev": log_file.st.st_dev,
        "ino": log_file.st.st_ino,
        "head": log_file.head(),
        "offset": offset,
        "time": prev,
        "transaction": transaction,
    }


def find_cursor(logs, cursor):
    """The index of the file the cursor stopped in, None when it is gone."""
    for index, log_file in enumerate(logs):
        if log_file.identity != (cursor["dev"], cursor["ino"]):
            continue
        if not log_file.compressed and cursor["offset"] > log_file.st.st_size:
            return None
        if log_file.head() != cursor["head"]:
            return None
        return index
    return None


# --- The read -----------------------------------------------------------------


class DpkgLog:
    """The events since the cursor.

    read() returns them and keeps the cursor past them in `pending`; commit()
    writes it once the server acknowledged the events (`acknowledged`). With
    cursor_path None (a --dry-run, or the contract replay) no cursor is read
    or written. newest:
    keep the events of the last DRY_RUN_TRANSACTIONS transactions of the
    backfill window instead of the oldest MAX_EVENTS.
    """

    def __init__(self, cursor_path=None, newest=False):
        self.cursor_path = cursor_path
        self.newest = newest
        self.pending = None
        self.pending_truncated = False
        # The last committed read was cut at MAX_EVENTS: more follows.
        self.more = False
        self._failure = None
        self._save_failed = False
        self._committed = None

    def read(self, now, log_path, localtime_path):
        """(events, truncated): events None when the log cannot be read."""
        self.pending = None
        self.pending_truncated = False
        try:
            events, truncated, cursor = self._read(now, log_path, localtime_path)
        except Unreadable as e:
            level = e.level if e.reason != self._failure else "debug"
            log(f"dpkg_events: dpkg.log not read: {e.reason}", level)
            self._failure = e.reason
            return None, False
        except Exception as e:
            # A read error, a damaged or half-written .gz (OSError, EOFError,
            # zlib.error), or a line the parser did not expect: the events
            # read null, never the whole apt_state read failed.
            reason = type(e).__name__
            level = "error" if reason != self._failure else "debug"
            log(f"dpkg_events: dpkg.log not read: {reason}", level)
            self._failure = reason
            return None, False
        self._failure = None
        self.pending = cursor
        self.pending_truncated = truncated
        return events, truncated

    def commit(self):
        """The server acknowledged what read() returned: move the cursor past it."""
        self.more = self.pending_truncated
        cursor, self.pending = self.pending, None
        if cursor is None or self.cursor_path is None:
            return
        # Kept in memory too: the next read resumes past these events even
        # when the file cannot be written.
        self._committed = cursor
        try:
            save_cursor(self.cursor_path, cursor)
        except OSError as e:
            level = "debug" if self._save_failed else "error"
            log(f"dpkg_events: cannot save the cursor: {e.strerror}", level)
            self._save_failed = True
            return
        self._save_failed = False

    def _read(self, now, log_path, localtime_path):
        zone = load_zone(localtime_path)
        logs = open_logs(log_path)
        try:
            result = self._scan(logs, zone, now)
            if _identities(log_path) != {f.name: f.identity for f in logs}:
                # Rotated during the read: a file may have been missed.
                raise Unreadable("rotated", "info")
            return result
        finally:
            close_logs(logs)

    def _scan(self, logs, zone, now):
        cursor = self._committed
        if cursor is None and self.cursor_path is not None and not self.newest:
            cursor = load_cursor(self.cursor_path)
        floor = now - BACKFILL
        first, offset, prev, transaction = 0, 0, None, None
        resumed = False
        if cursor is not None:
            index = find_cursor(logs, cursor)
            if index is None:
                floor = max(floor, cursor["time"] or 0)
            else:
                resumed = True
                first, offset = index, cursor["offset"]
                prev, transaction = cursor["time"], cursor["transaction"]
        events = deque(maxlen=MAX_EVENTS) if self.newest else []
        dropped = False
        # "[]" plus each event and its ", ".
        size = 2
        position = None
        stamp = epoch = None
        for index in range(first, len(logs)):
            log_file = logs[index]
            last = index == len(logs) - 1
            if not (last or (resumed and index == first)):
                if log_file.st.st_mtime < floor - MTIME_SLACK:
                    continue
            start = offset if index == first else 0
            for begin, end, line in lines(log_file.stream(), start):
                parsed = parse_line(line)
                if parsed is None:
                    position = (log_file, end)
                    continue
                local, words, logged = parsed
                if local != stamp:
                    stamp, epoch = local, to_utc(zone, local, prev)
                action = words[0]
                opened = transaction
                if transaction is None or (
                    action == "startup" and epoch - prev > TRANSACTION_GAP
                ):
                    opened = epoch
                event = None
                if action in CHANGE_ACTIONS and len(words) == 4 and epoch >= floor:
                    event = make_event(logged, epoch, opened, action, *words[1:])
                if event is not None:
                    if self.newest:
                        dropped = dropped or len(events) == MAX_EVENTS
                    else:
                        grown = size + len(json.dumps(event)) + 2
                        if len(events) == MAX_EVENTS or grown > MAX_EVENTS_BYTES:
                            cut = _cursor(log_file, begin, prev, transaction)
                            return events, True, cut
                        size = grown
                    events.append(event)
                prev, transaction = epoch, opened
                position = (log_file, end)
        cursor_out = None
        if position is not None:
            cursor_out = _cursor(position[0], position[1], prev, transaction)
        if not self.newest:
            return events, False, cursor_out
        recent = list(dict.fromkeys(e["transaction"] for e in events))
        keep = set(recent[-DRY_RUN_TRANSACTIONS:])
        shown = [e for e in events if e["transaction"] in keep]
        return shown, dropped or len(shown) < len(events), None
