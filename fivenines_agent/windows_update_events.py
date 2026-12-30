"""What Windows installed: the update client's own entries in the System log,
19 (installed) and 20 (failed), read as the agent's unprivileged account.

SERVER-DRIVEN: read only while the config carries the TOP-LEVEL
`windows_update_events` key beside `windows_update` (windows_update's worker);
without it the log is not opened and the payload has no such field.

The filter is in the query itself (the provider, the two ids, then the cursor
or the first read's 30 days): Windows reads its log, the agent only what it
sends. The cursor is the last entry read and stored: its record number and
its time. A read starts AT it. When that record is gone, or is another one (a
cleared log numbers its records from 1 again, a full one drops its oldest),
the whole log is read again; an entry keeps its key, so what is sent twice is
stored once.

A read retrieves at most MAX_EVENTS entries, one that does not read included,
and sends at most MAX_EVENTS_BYTES of their JSON, the oldest first; the rest
follows DRAIN_INTERVAL later. The cursor moves only when the server answers
`history_events: "stored"`: any other answer (one that predates the field too)
keeps it and the entries are read again. MAX_EVENTS entries in a row of which
none reads are a log that cannot be read: the history is null and the cursor
stays, on purpose (and so is a log whose damaged entries, each asked twice,
outlast TIMEOUT).

The read runs on its own worker, abandoned after TIMEOUT, and never inside the
pass that reads the rest (windows_update.read).

Never sent: the computer's name, an account, the service the update came
from. The contract is
tests/fixtures/windows_update_history/windows_update_history_contract_payload.json.
"""

import calendar
import hashlib
import html
import json
import os
import re
import stat
import time
from itertools import islice

from fivenines_agent.bounded import WorkerTimeout, call_bounded
from fivenines_agent.debug import log
from fivenines_agent.scrub import scrub_str
from fivenines_agent.state_file import replace_file
from fivenines_agent.windows_update_common import FILETIME_EPOCH, _guid, _hresult, _int


FIELD = "history_events"
ACK_VALUE = "stored"
CURSOR_FILE = "windows_update_events_cursor"
CURSOR_VERSION = 1
CURSOR_MAX_BYTES = 4096

SYSTEM_LOG = "System"
PROVIDER = "Microsoft-Windows-WindowsUpdateClient"
INSTALLED = 19
FAILED = 20
RESULTS = {INSTALLED: "succeeded", FAILED: "failed"}

# The first read (no cursor) goes back this far.
BACKFILL = 30 * 86400
MAX_EVENTS = 5000
MAX_EVENTS_BYTES = 1_500_000
DRY_RUN_ENTRIES = 20
# The filter walks the whole log, 20 MB by default and as large as its
# administrator made it: a very large one on a slow disk must be read once.
TIMEOUT = 120

TITLE_MAX = 256
MAX_KBS = 16

# The entry's fields, by name: the order they come in is not relied on.
DATA_TITLE = "updateTitle"
DATA_ID = "updateGuid"
DATA_REVISION = "updateRevisionNumber"
DATA_ERROR = "errorCode"
_DATA = re.compile(
    rf"<Data Name=['\"]({DATA_TITLE}|{DATA_ID}|{DATA_REVISION}|{DATA_ERROR})['\"]>"
    r"([^<]*)</Data>"
)
_TIME = re.compile(r"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{1,9}))?Z", re.ASCII)
# Not \b: a letter of any script may touch the number in a translated title.
_KB = re.compile(r"(?<![A-Za-z0-9])KB([0-9]{4,10})(?![0-9])", re.IGNORECASE)


class Unreadable(Exception):
    """The log answered nothing the cursor can follow."""


def acknowledged(response):
    """True when the server's answer says it stored the entries."""
    return (
        isinstance(response, dict)
        and response.get("status") == "ok"
        and response.get(FIELD) == ACK_VALUE
    )


def select(since=None, at=None):
    """The query for the two ids: logged since an epoch, or from a record
    number on (that record included), or the whole log."""
    condition = ""
    if since is not None:
        moment = time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime(since))
        condition = f" and TimeCreated[@SystemTime>='{moment}']"
    elif at is not None:
        condition = f" and EventRecordID>={at}"
    return (
        f"*[System[Provider[@Name='{PROVIDER}'] and "
        f"(EventID={INSTALLED} or EventID={FAILED}){condition}]]"
    )


def ticks(text):
    """An event's SystemTime (UTC, up to 9 fractional digits) as a FILETIME:
    whole 100 ns since 1601, never through a float. None if not one."""
    match = _TIME.fullmatch(text) if isinstance(text, str) else None
    if match is None:
        return None
    try:
        moment = time.strptime(match.group(1), "%Y-%m-%dT%H:%M:%S")
    except ValueError:
        return None
    fraction = int((match.group(2) or "").ljust(7, "0")[:7])
    return calendar.timegm(moment) * 10_000_000 + fraction + FILETIME_EPOCH


def event_key(record_id, when, event_id, update_id, revision):
    """sha256 (hex) of the record's identity, a field it has not empty."""
    parts = (record_id, when, event_id, update_id, revision)
    text = "|".join("" if part is None else str(part) for part in parts)
    return hashlib.sha256(text.encode("ascii")).hexdigest()


def title_kbs(title):
    """The KB numbers a title names, in its order, each once."""
    found = dict.fromkeys("KB" + number for number in _KB.findall(title))
    return list(found)[:MAX_KBS]


def make_event(record, when, xml):
    """An entry as sent; None for one without a title, which names no update."""
    data = {name: html.unescape(value) for name, value in _DATA.findall(xml)}
    title = data.get(DATA_TITLE, "").strip()
    event_id = record["event_id"]
    if not title or event_id not in RESULTS:
        return None
    update_id = _guid(data.get(DATA_ID))
    revision = _int(data.get(DATA_REVISION))
    return {
        "key": event_key(record["record_id"], when, event_id, update_id, revision),
        "record_id": record["record_id"],
        "time": record["time"][:19] + "Z",
        "result": RESULTS[event_id],
        "hresult": _hresult(data.get(DATA_ERROR)) if event_id == FAILED else None,
        "update_id": update_id,
        "revision": revision,
        "kb": title_kbs(title),
        "title": scrub_str(title, TITLE_MAX),
    }


# --- The cursor ---------------------------------------------------------------


def _position(record):
    """The cursor that stands on this record; None when it does not read."""
    when = ticks(record["time"]) if record is not None else None
    if when is None:
        return None
    return {
        "version": CURSOR_VERSION,
        "record_id": record["record_id"],
        "ticks": when,
    }


def _valid_cursor(cursor):
    return (
        isinstance(cursor, dict)
        and set(cursor) == {"version", "record_id", "ticks"}
        and all(type(value) is int and value >= 0 for value in cursor.values())
        and cursor["version"] == CURSOR_VERSION
    )


def load_cursor(path):
    """The cursor an earlier read left; None when there is none, or it is not
    as the agent wrote it (the first read's 30 days again, under their keys).
    One that is there and cannot be opened is no first read: Unreadable."""
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))
    except FileNotFoundError:
        return None
    except OSError:
        raise Unreadable("its cursor cannot be opened") from None
    try:
        # open() did not block on a FIFO (O_NONBLOCK), read() would.
        regular = stat.S_ISREG(os.fstat(fd).st_mode)
        raw = os.read(fd, CURSOR_MAX_BYTES + 1) if regular else b""
    finally:
        os.close(fd)
    try:
        cursor = json.loads(raw) if len(raw) <= CURSOR_MAX_BYTES else None
    except ValueError:
        cursor = None
    if not _valid_cursor(cursor):
        log("windows_update: ignoring an unreadable history cursor", "error")
        return None
    return cursor


def save_cursor(path, cursor):
    """Owner-only, whole or not at all. Raises OSError."""
    replace_file(
        path,
        json.dumps(cursor, sort_keys=True).encode("ascii"),
        temp_name=os.path.basename(path) + ".tmp",
    )


# --- The read -----------------------------------------------------------------


def _take(records):
    """(events, whether more wait, the cursor past them, how many entries were
    passed over) of (record, xml) pairs, oldest first; the cursor None when
    nothing was read. An entry is passed over when it did not render or parse,
    or has no time or no title."""
    events = []
    # "[]" plus each entry and its ", ".
    size = 2
    retrieved = passed = 0
    position = None
    cut = False
    for record, xml in records:
        if retrieved == MAX_EVENTS:
            cut = True
            break
        retrieved += 1
        here = _position(record)
        if here is None:
            passed += 1
            continue
        event = make_event(record, here["ticks"], xml)
        if event is None:
            passed += 1
        else:
            size += len(json.dumps(event)) + 2
            if size > MAX_EVENTS_BYTES:
                cut = True
                break
            events.append(event)
        position = here
    if cut and position is None:
        # Nothing to move the cursor to: the same entries for ever.
        raise Unreadable("no entry reads")
    return events, cut, position, passed


def _past(backend, cursor):
    """The entries past the cursor; without one, the first read's 30 days."""
    if cursor is None:
        return _take(backend.system_log(select(since=backend.now() - BACKFILL)))
    records = iter(backend.system_log(select(at=cursor["record_id"])))
    first = next(records, None)
    if first is not None and _position(first[0]) == cursor:
        return _take(records)
    log("windows_update: the log no longer holds the last entry read", "debug")
    return _take(backend.system_log(select()))


def _newest(backend):
    """--dry-run: the last entries of the last 30 days, oldest first."""
    query = select(since=backend.now() - BACKFILL)
    found = backend.system_log(query, newest_first=True)
    records = list(islice(found, DRY_RUN_ENTRIES + 1))
    events, cut, _, passed = _take(reversed(records[:DRY_RUN_ENTRIES]))
    return events, cut or len(records) > DRY_RUN_ENTRIES, None, passed


class UpdateHistory:
    """read() returns (events, truncated), events None when the log cannot be
    read, and keeps the cursor past them in `pending`; commit() writes it once
    the server stored them. newest (a --dry-run): the last entries, no cursor
    read or written."""

    def __init__(self, cursor_path=None, newest=False):
        self.cursor_path = cursor_path
        self.newest = newest
        self.pending = None
        self.pending_truncated = False
        # The last committed read was cut: more follows.
        self.more = False
        self._committed = None
        self._stalled = None
        self._failure = None
        self._save_failed = False
        self._passed = 0

    def _bounded(self, backend):
        if self._stalled is not None and self._stalled.is_alive():
            raise Unreadable("an earlier read still runs")
        self._stalled = None
        # The worker answers and changes nothing here: one that outlives its
        # bound cannot move the cursor later.
        committed = self._committed

        def read():
            if self.newest:
                return _newest(backend)
            return _past(backend, committed or load_cursor(self.cursor_path))

        try:
            return call_bounded(read, TIMEOUT, name="windows-update-history")
        except WorkerTimeout as stalled:
            self._stalled = stalled.worker
            raise Unreadable(f"no answer within {TIMEOUT}s") from None

    def read(self, backend):
        self.pending, self.pending_truncated = None, False
        started = time.monotonic()
        try:
            events, truncated, cursor, passed = self._bounded(backend)
        except Exception as e:
            # The kind of error only: its text may quote the log.
            reason = str(e) if isinstance(e, Unreadable) else type(e).__name__
            level = "debug" if reason == self._failure else "error"
            log(f"windows_update: history not read: {reason}", level)
            self._failure = reason
            return None, False
        self._failure = None
        took = round((time.monotonic() - started) * 1000)
        log(f"windows_update: history: {len(events)} entries in {took} ms", "debug")
        if passed:
            level = "debug" if passed == self._passed else "error"
            log(f"windows_update: history: {passed} entries passed over", level)
        self._passed = passed
        self.pending, self.pending_truncated = cursor, truncated
        return events, truncated

    def commit(self):
        """The server stored what read() returned: the cursor moves past it."""
        self.more = self.pending_truncated
        cursor, self.pending = self.pending, None
        if cursor is None:
            return
        # Kept in memory too: the next read resumes past these entries even
        # when the file cannot be written.
        self._committed = cursor
        try:
            save_cursor(self.cursor_path, cursor)
        except OSError as e:
            level = "debug" if self._save_failed else "error"
            log(f"windows_update: cannot save the history cursor: {e.strerror}", level)
            self._save_failed = True
            return
        self._save_failed = False
