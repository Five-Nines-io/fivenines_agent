"""Step 3 of the dnf reader: `package_events`, every package change dnf made
(DNF.7, fivenines_server#3246; design "Change history (step 3)").

Read only under the server's top-level `dnf_events` key (G2), after step 1's
consistent read and before the repository checks, with its own budget and
command slot (R7). Two sources:

- dnf 4: /var/log/dnf.rpm.log and its rotated files (`DnfRpmLog`). Each line
  `<ISO time with offset> SUBDEBUG <Action>: <nevra>`; a transaction is one
  dnf process's lines, opened by `INFO --- logging initialized ---`. Every
  root dnf process writes that marker, a command that runs no transaction
  too, so a marker closes the open transaction only when none of its
  primaries (Upgrade, Downgrade, Reinstall) waits for its partner, or when
  it comes more than OPEN_HOLD after the transaction's newest change line
  (F1; markers never count, makecache writes one every hour, and a dnf
  still logging changes is still running, p3/adversarial-native#1/2#1): a
  concurrent marker is otherwise ignored, which can split an install-only
  transaction's grouping in two (no event lost or repeated). rpm's error
  lines drop the change it did not make (F2): `Error in PREIN scriptlet` and
  `Error unpacking` the newest install-side line of that package,
  `Error in PREUN scriptlet` the newest removal. A line dated less than
  SETTLE before the read's clock holds the cursor (its error line may still
  come), and so does a primary waiting for its partner, until OPEN_HOLD
  after its transaction's newest change line (then sent with `from` null: a
  killed transaction).
- dnf5: `history list --json`, then `history info <ids> --json`
  (`Dnf5History`). An `Ok` transaction gives its events (E29); a running
  one (end_time 0) holds the cursor while it is the newest, and is passed
  once a later one exists (dnf5's lock); an `Error` one whose rpmdb changed
  gives the install-side entries rpm shows it installed (F3, `Installed`),
  never a removal; any other is passed.

Each event is {key, time, transaction, action, name, arch, from, to}, the
times ISO 8601 UTC. The key is the sha256 of the manager, the time as logged
(the dnf 4 line's own text, offset included; dnf5's start_time as printed),
the action word as logged, the nevra and, for a pair, its partner's nevra,
so a lost cursor or a reinstalled agent never repeats an event. Nothing else
of the history leaves the host: no user, command line, comment, reason,
repository or scriptlet output.

The cursor (`<config_dir>/dnf_events_cursor`, one file for both versions: a
cursor of the other version is ignored) is written only by commit(), which
the worker calls only on `{"status": "ok", "package_events": "stored"}`.
"""

import hashlib
import json
import os
import re
import stat
from collections import deque
from datetime import datetime, timezone

from fivenines_agent import apt_state, dnf_state
from fivenines_agent.debug import log
from fivenines_agent.dpkg_events import (
    Unreadable,
    close_logs,
    lines,
    open_files,
)
from fivenines_agent.scrub import scrub_str
from fivenines_agent.state_file import replace_file

CURSOR_FILE = "dnf_events_cursor"
# The server's answer once it stored the events (the worker commits only then).
ACK_FIELD = "package_events"
ACK_VALUE = "stored"
CURSOR_VERSION = 1

# The first read (no cursor) goes back this far; no older event is ever sent.
BACKFILL = 7 * 86400
# At most this many events per payload, and this many bytes of their JSON:
# the oldest, the rest read DRAIN_INTERVAL later.
MAX_EVENTS = 5000
MAX_EVENTS_BYTES = 1_500_000
DRY_RUN_TRANSACTIONS = 5
# A primary waiting for its partner holds this long after its transaction's
# newest change line.
OPEN_HOLD = 3600
# A line this recent holds the cursor: rpm's error line for it may follow.
SETTLE = 120

RPM_LOG_DIR = "/var/log"
RPM_LOG = RPM_LOG_DIR + "/dnf.rpm.log"
MAX_ROTATED = 64
# A rotated file older than the floor by more than this is not read.
MTIME_SLACK = 86400
CURSOR_MAX_BYTES = 4096
FIELD_MAX = 256
ARCH_MAX = 64
# dnf5: the ids one `history info` asks for.
INFO_BATCH = 100

_HEAD = re.compile(r"[0-9a-f]{64}")
# `<time><offset> <LEVEL> <message>`, dnf's `%Y-%m-%dT%H:%M:%S%z`; a literal
# `Z` (UTC, as an older dnf may write it) reads as +0000
# (p3/adversarial-native#1/2#2).
_LINE = re.compile(
    rb"(\d{4})-(\d\d)-(\d\d)T(\d\d):(\d\d):(\d\d)(?:([+-])(\d\d)(\d\d)|Z) ([A-Z]+) (.*)"
)
_MARKER = "--- logging initialized ---"
_CHANGE = re.compile(r"([A-Z][a-z]+): (\S+)")
_PREIN = re.compile(r"Error in PREIN scriptlet in rpm package (\S+)")
_PREUN = re.compile(r"Error in PREUN scriptlet in rpm package (\S+)")
_UNPACK = re.compile(r"Error unpacking rpm package (\S+)")

# dnf 4's primaries and the partner each one waits for (dnf/transaction.py).
_PRIMARY = {
    "Upgrade": "Upgraded",
    "Downgrade": "Downgraded",
    "Reinstall": "Reinstalled",
}
_PARTNER = {partner: primary for primary, partner in _PRIMARY.items()}
_ACTION = {
    "Upgrade": "upgrade",
    "Downgrade": "downgrade",
    "Reinstall": "reinstall",
    "Installed": "install",
    "Obsolete": "install",
    "Erase": "remove",
    "Obsoleted": "remove",
}
_INSTALL_SIDE = ("Installed", "Upgrade", "Downgrade", "Reinstall", "Obsolete")
_REMOVE_SIDE = ("Erase", "Obsoleted")

# dnf5's actions: its Replaced is the partner of these.
_DNF5_PRIMARY = {
    "Upgrade": "upgrade",
    "Downgrade": "downgrade",
    "Reinstall": "reinstall",
}
_DNF5_SINGLE = {"Install": "install", "Remove": "remove"}
_DNF5_PARTNER = "Replaced"


def _iso(epoch):
    return datetime.fromtimestamp(epoch, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def acknowledged(response):
    """True when the server's answer says it stored the package events."""
    return (
        isinstance(response, dict)
        and response.get("status") == "ok"
        and response.get(ACK_FIELD) == ACK_VALUE
    )


def event_key(logged, action, nevra, partner=None):
    """sha256 (hex) of the manager, the time as logged, the action word as
    logged, the nevra and, for a pair, its partner's nevra, joined by
    newlines."""
    parts = [dnf_state.MANAGER, logged, action, nevra]
    if partner is not None:
        parts.append(partner)
    return hashlib.sha256("\n".join(parts).encode("utf-8")).hexdigest()


def split_nevra(nevra):
    """(name, arch, evr) of `name-[epoch:]version-release.arch`, the evr as
    dnf spells it (a leading `0:` dropped, step 2's rule); None when it does
    not read."""
    if not isinstance(nevra, str) or not nevra or any(c.isspace() for c in nevra):
        return None
    base, dot, arch = nevra.rpartition(".")
    if not dot or not arch or "-" in arch:
        return None
    parts = base.rsplit("-", 2)
    if len(parts) != 3 or not all(parts):
        return None
    name, version, release = parts
    epoch, colon, bare = version.rpartition(":")
    if colon and (not epoch.isdigit() or not epoch.isascii() or not bare):
        return None
    return name, arch, dnf_state._dnf_evr(f"{version}-{release}")


def _scrub(value, max_len=FIELD_MAX):
    if value is None:
        return None
    value = scrub_str(value, max_len)
    return value if value else None


def make_event(key, epoch, transaction, action, name, arch, frm, to):
    return {
        "key": key,
        "time": _iso(epoch),
        "transaction": _iso(transaction),
        "action": action,
        "name": _scrub(name),
        "arch": _scrub(arch, ARCH_MAX),
        "from": _scrub(frm),
        "to": _scrub(to),
    }


class _Events:
    """The events of one read, oldest first, under MAX_EVENTS and
    MAX_EVENTS_BYTES (newest: no bound, the dry run's last transactions are
    kept at the end). A key already taken is not added twice (dnf 4: the
    same lines in a file being compressed)."""

    def __init__(self, newest):
        self.newest = newest
        self.items = deque(maxlen=MAX_EVENTS) if newest else []
        # newest: each event's run (dnf 4 its transaction, dnf5 its id:
        # two dnf5 runs can start in the same second).
        self.groups = deque(maxlen=MAX_EVENTS)
        self.keys = set()
        self.dropped = False
        # "[]" plus each event and its ", ".
        self.size = 2

    def add(self, event, group=None):
        """False when the event does not fit: the read stops before it."""
        if event["key"] in self.keys:
            return True
        if self.newest:
            self.dropped = self.dropped or len(self.items) == MAX_EVENTS
            self.groups.append(event["transaction"] if group is None else group)
        else:
            grown = self.size + len(json.dumps(event)) + 2
            if len(self.items) == MAX_EVENTS or grown > MAX_EVENTS_BYTES:
                return False
            self.size = grown
        self.keys.add(event["key"])
        self.items.append(event)
        return True

    def shown(self):
        """newest: (the last DRY_RUN_TRANSACTIONS transactions' events,
        whether any was left out)."""
        events = list(self.items)
        groups = list(self.groups)
        keep = set(list(dict.fromkeys(groups))[-DRY_RUN_TRANSACTIONS:])
        shown = [e for e, g in zip(events, groups) if g in keep]
        return shown, self.dropped or len(shown) < len(events)


# --- The cursor ---------------------------------------------------------------


def _is_count(value):
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def _valid_rpm_log_cursor(cursor):
    # Every key present: the read indexes each one.
    if not all(k in cursor for k in ("head", "transaction")):
        return False
    for field in ("dev", "ino", "offset", "time"):
        if not _is_count(cursor.get(field)):
            return False
    transaction = cursor.get("transaction")
    if transaction is not None and not _is_count(transaction):
        return False
    # Null when the file's first line is longer than LINE_MAX.
    head = cursor.get("head")
    return head is None or (isinstance(head, str) and _HEAD.fullmatch(head) is not None)


def _valid_history_cursor(cursor):
    for field in ("id", "start_time", "first_start_time"):
        if not _is_count(cursor.get(field)):
            return False
    # The key of the last event sent of a transaction a read cut inside.
    if "sent" not in cursor:
        return False
    sent = cursor["sent"]
    return sent is None or (isinstance(sent, str) and _HEAD.fullmatch(sent) is not None)


_VALIDATORS = {4: _valid_rpm_log_cursor, 5: _valid_history_cursor}


def load_cursor(path, dnf_version):
    """The cursor an earlier read of this dnf version left, None when there
    is none, it is the other version's, or it cannot be read as the agent
    wrote it (the read then backfills; the keys keep it from repeating
    events)."""
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))
    except FileNotFoundError:
        return None
    except OSError as e:
        log(f"dnf_events: cannot open the cursor: {e.strerror}", "error")
        return None
    try:
        # open() did not block on a FIFO (O_NONBLOCK), read() would.
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            log("dnf_events: the cursor is not a regular file", "error")
            return None
        raw = os.read(fd, CURSOR_MAX_BYTES + 1)
    finally:
        os.close(fd)
    try:
        cursor = json.loads(raw) if len(raw) <= CURSOR_MAX_BYTES else None
    except ValueError:
        cursor = None
    if (
        not isinstance(cursor, dict)
        or cursor.get("version") != CURSOR_VERSION
        # An int first: a list or a dict is not hashable, and the
        # membership test would raise on it (p2/outside-voice#9).
        or not _is_count(cursor.get("dnf_version"))
        or cursor["dnf_version"] not in _VALIDATORS
    ):
        log("dnf_events: ignoring an unreadable cursor", "error")
        return None
    if cursor["dnf_version"] != dnf_version:
        # dnf upgraded or replaced: the other source, read from its backfill.
        return None
    if not _VALIDATORS[dnf_version](cursor):
        log("dnf_events: ignoring an unreadable cursor", "error")
        return None
    return cursor


def save_cursor(path, cursor):
    """Owner-only, through `dnf_events_cursor.tmp` (the name the uninstallers
    remove) then os.replace: no torn cursor. Raises OSError."""
    replace_file(
        path,
        json.dumps(cursor, sort_keys=True).encode("ascii"),
        temp_name=os.path.basename(path) + ".tmp",
    )


def _floor_from(floor, cursor_time, now):
    """The floor of a read that lost its cursor's place: from the cursor's
    time, unless that time is more than OPEN_HOLD ahead of the clock (it
    was taken before the clock moved back: the lines since are below it),
    then the backfill window (the keys drop what is sent again)."""
    if cursor_time > now + OPEN_HOLD:
        return floor
    return max(floor, cursor_time)


class _EventLog:
    """What both sources share: read() returns (events, truncated), events
    None when the history cannot be read, and keeps the cursor past them in
    `pending`; commit() writes it once the server acknowledged them. With
    cursor_path None (a --dry-run, or the contract replay) no cursor is read
    or written. newest: the events of the last DRY_RUN_TRANSACTIONS
    transactions of the backfill window instead of the oldest MAX_EVENTS."""

    DNF_VERSION = 0
    SOURCE = ""

    def __init__(self, cursor_path=None, newest=False):
        self.cursor_path = cursor_path
        self.newest = newest
        self.pending = None
        self.pending_truncated = False
        # The last committed read was cut: more follows (the 10-minute drain).
        self.more = False
        self._failure = None
        self._save_failed = False
        self._committed = None
        self._installed = None
        self._main = {}
        self._main_read = True
        # dnf5 Error transactions dated ahead already logged, by start.
        self._ahead_logged = set()

    def _cursor(self):
        if self.newest or self.cursor_path is None:
            return None
        if self._committed is not None:
            return self._committed
        return load_cursor(self.cursor_path, self.DNF_VERSION)

    def read(self, now, run=None, installed=None, main=None, main_read=True):
        """(events, truncated): events None when the history cannot be read.
        run: the command runner (dnf5), argv -> (exit status, stdout,
        stderr). installed: the read's `Installed` (dnf5's Error
        transactions are judged against it). main: dnf 4's [main] options
        as the read found them (its logdir); main_read False when dnf.conf
        is there but could not be read or parsed (the logdir unknown)."""
        self._installed = installed if installed is not None else Installed()
        self._main = main or {}
        self._main_read = main_read
        self.pending = None
        self.pending_truncated = False
        try:
            events, truncated, cursor = self._read(now, run)
        except Exception as e:
            # Unreadable, a command that failed or timed out, a damaged or
            # half-written .gz (OSError, EOFError, zlib.error), output the
            # parser did not expect: the events read null, never the read.
            reason = getattr(e, "reason", None) or type(e).__name__
            level = getattr(e, "level", "error") if reason != self._failure else "debug"
            log(f"dnf_events: {self.SOURCE} not read: {reason}", level)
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
            log(f"dnf_events: cannot save the cursor: {e.strerror}", level)
            self._save_failed = True
            return
        self._save_failed = False

    def _read(self, now, run):  # pragma: no cover - each source defines it
        raise NotImplementedError


# --- dnf 4: dnf.rpm.log -------------------------------------------------------


def parse_line(line):
    """(epoch, the time as logged, level, message) of a dnf.rpm.log line,
    None otherwise (scriptlet output, rpm's own `error:` lines, a blank)."""
    if line is None:
        return None
    match = _LINE.fullmatch(line)
    if match is None:
        return None
    year, month, day, hour, minute, second = (int(g) for g in match.groups()[:6])
    offset = 0
    if match.group(7) is not None:
        sign, off_h, off_m = match.group(7), int(match.group(8)), int(match.group(9))
        if off_h > 23 or off_m > 59:
            return None
        offset = (off_h * 3600 + off_m * 60) * (1 if sign == b"+" else -1)
    try:
        parsed = datetime(year, month, day, hour, minute, second, tzinfo=timezone.utc)
    except ValueError:
        return None
    epoch = int(parsed.timestamp()) - offset
    if epoch <= 0:
        return None
    logged = line[: match.start(10) - 1].decode("ascii")
    message = match.group(11).decode("utf-8", "replace")
    return epoch, logged, match.group(10).decode("ascii"), message


def _names(log_path):
    """[(name, number, compressed)] of the rotated files (`.N` and `.N.gz`,
    both kept: dnf's log_compress renames only the .gz files, so a plain one
    from before the option stays beside them), then the live file (number
    0). None when the directory does not exist."""
    directory, base = os.path.split(log_path)
    try:
        listing = os.listdir(directory)
    except FileNotFoundError:
        return None
    except OSError:
        raise Unreadable("unreadable")
    pattern = re.compile(re.escape(base) + r"\.([1-9][0-9]{0,3})(\.gz)?")
    rotated = []
    for name in listing:
        match = pattern.fullmatch(name)
        if match is not None:
            rotated.append((name, int(match.group(1)), bool(match.group(2))))
    rotated.sort(key=lambda r: (r[1], r[2]))
    names = rotated[:MAX_ROTATED]
    if base in listing:
        names.append((base, 0, False))
    return names


def _identities(log_path):
    """{name: (dev, ino)} of the log's files as listed now."""
    directory = os.path.dirname(log_path)
    found = {}
    for name, _number, _compressed in _names(log_path) or []:
        try:
            st = os.stat(os.path.join(directory, name))
        except OSError:
            continue
        found[name] = (st.st_dev, st.st_ino)
    return found


def open_logs(log_path):
    """The log's files, opened, oldest first: the rotated ones by their
    mtime (a higher number first on a tie), the live one last."""
    names = _names(log_path) or []
    numbers = {name: number for name, number, _compressed in names}
    logs = open_files(os.path.dirname(log_path), [(name, gz) for name, _n, gz in names])
    rotated = [f for f in logs if numbers[f.name]]
    rotated.sort(key=lambda f: (f.st.st_mtime_ns, -numbers[f.name]))
    return rotated + [f for f in logs if not numbers[f.name]]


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


class _Item:
    """One change line of the open read: where it is (the cursor may stop
    at it), what it says, and what it came to."""

    __slots__ = (
        "log_file",
        "begin",
        "transaction",
        "epoch",
        "logged",
        "word",
        "nevra",
        "name",
        "arch",
        "evr",
        "partner",
        "state",
        "open",
        "run",
    )

    # state: "waiting" (a primary without its partner), "done" (an event),
    # "dropped" (rpm's error line: no event), "none" (no event: older than
    # the floor, or a nevra that does not read).

    def __init__(self, log_file, begin, transaction, epoch, logged, word, nevra):
        self.log_file = log_file
        self.begin = begin
        self.transaction = transaction
        self.epoch = epoch
        self.logged = logged
        self.word = word
        self.nevra = nevra
        split = split_nevra(nevra)
        self.name, self.arch, self.evr = split if split else (None, None, None)
        self.partner = None
        # In the open transaction: rpm's error lines may still drop it.
        self.open = True
        # Which run of the scan it is in (the dry run's grouping).
        self.run = 0
        if split is None:
            self.state = "none"
        elif word in _PRIMARY:
            self.state = "waiting"
        else:
            self.state = "done"


class DnfRpmLog(_EventLog):
    """dnf 4's events, from /var/log/dnf.rpm.log and its rotated files."""

    DNF_VERSION = 4
    SOURCE = "dnf.rpm.log"

    def __init__(self, cursor_path=None, newest=False, log_path=None):
        super().__init__(cursor_path, newest)
        # None: RPM_LOG, under the replay's root when there is one.
        self.log_path = log_path

    def _read(self, now, run):
        logdir = self._main.get("logdir")
        if not self._main_read or (
            logdir is not None and os.path.normpath(logdir) != RPM_LOG_DIR
        ):
            # dnf writes its log elsewhere, or dnf.conf could not be read
            # (where it logs is unknown): never followed, and the default
            # path would read as an empty log (no change), so unknown.
            raise Unreadable("logdir")
        log_path = self.log_path or apt_state._path(RPM_LOG)
        logs = open_logs(log_path)
        try:
            result = self._scan(logs, now)
            if _identities(log_path) != {f.name: f.identity for f in logs}:
                # Rotated during the read: a file may have been missed.
                raise Unreadable("rotated", "info")
            return result
        finally:
            close_logs(logs)

    def _scan(self, logs, now):
        cursor = self._cursor()
        floor = now - BACKFILL
        first, offset, transaction = 0, 0, None
        resumed = False
        if cursor is not None:
            index = find_cursor(logs, cursor)
            if index is None:
                # Rotated with compression, or replaced: every file again
                # from the cursor's time (that second's events repeat under
                # their keys).
                floor = _floor_from(floor, cursor["time"], now)
            else:
                resumed = True
                first, offset = index, cursor["offset"]
                transaction = cursor["transaction"]
        scan = _Scan(now, floor, transaction, _Events(self.newest))
        for index in range(first, len(logs)):
            log_file = logs[index]
            last = index == len(logs) - 1
            if not (last or (resumed and index == first)):
                if log_file.st.st_mtime < floor - MTIME_SLACK:
                    continue
            start = offset if index == first else 0
            for begin, end, line in lines(log_file.stream(), start):
                if not scan.line(log_file, begin, end, line):
                    return scan.events.items, True, scan.cursor_at(scan.cut)
        scan.finish()
        if scan.cut is not None:
            return scan.events.items, True, scan.cursor_at(scan.cut)
        if self.newest:
            shown, truncated = scan.events.shown()
            return shown, truncated, None
        return scan.events.items, False, scan.cursor()


def _cursor_of(log_file, offset, epoch, transaction):
    return {
        "version": CURSOR_VERSION,
        "dnf_version": 4,
        "dev": log_file.st.st_dev,
        "ino": log_file.st.st_ino,
        "head": log_file.head(),
        "offset": offset,
        "time": epoch,
        "transaction": transaction,
    }


class _Scan:
    """dnf.rpm.log's lines, in order, into events."""

    def __init__(self, now, floor, transaction, events):
        self.now = now
        self.floor = floor
        self.transaction = transaction
        self.events = events
        # The markers read so far: the dry run groups
        # by it, since two markers can share a second (p2/outside-voice#11).
        self.runs = 0
        # The items not sent yet, in line order: the cursor stops at the
        # first one.
        self.queue = deque()
        # The open transaction's items (rpm's error lines look there), and
        # its primaries no partner took yet, by (word, name).
        self.current = []
        self.unpaired = {}
        # The time of the open transaction's newest change line: a waiting
        # primary is taken for killed only OPEN_HOLD after it.
        self.last_change = None
        # The transaction a marker just closed: its items stay held until
        # the next change line, since rpm's error line for its last change
        # may come after a concurrent dnf's marker.
        self.previous = []
        self.position = None
        self.time = None
        self.cut = None

    def settled(self, epoch):
        """A line older than SETTLE, or dated past OPEN_HOLD ahead (the
        clock moved back: it never holds for ever)."""
        return epoch <= self.now - SETTLE or epoch > self.now + OPEN_HOLD

    def line(self, log_file, begin, end, raw):
        """False when the events are full (cut at self.cut)."""
        parsed = parse_line(raw)
        if parsed is not None:
            epoch, logged, level, message = parsed
            if self.transaction is None:
                # The log starts inside a transaction.
                self.transaction = epoch
            if level == "INFO" and message == _MARKER:
                self.marker(epoch)
            elif level == "SUBDEBUG":
                self.change(log_file, begin, epoch, logged, message)
            elif level == "ERROR":
                self.error(message)
            self.time = epoch
        self.position = (log_file, end)
        return self.flush(closed=False)

    def marker(self, epoch):
        waiting = [i for i in self.current if i.state == "waiting"]
        if waiting and epoch - self.last_change <= OPEN_HOLD:
            # A dnf that runs no transaction, beside one that does (F1).
            return
        for item in waiting:
            # Killed before its partner: sent with `from` null.
            item.state = "done"
        if self.current:
            # A marker that closes nothing (no change since the last one,
            # concurrent dnfs) keeps the closed transaction held: rpm's
            # error line for its last change may still come.
            self._release()
            self.previous = self.current
        self.current = []
        self.unpaired = {}
        self.last_change = None
        self.transaction = epoch
        self.runs += 1

    def _release(self):
        for item in self.previous:
            item.open = False
        self.previous = []

    def change(self, log_file, begin, epoch, logged, message):
        match = _CHANGE.fullmatch(message)
        if match is None:
            return
        self._release()
        self.last_change = epoch
        word, nevra = match.groups()
        if word in _PARTNER:
            self.partner(word, nevra)
            return
        if word not in _ACTION:
            return
        item = _Item(log_file, begin, self.transaction, epoch, logged, word, nevra)
        item.run = self.runs
        self.queue.append(item)
        self.current.append(item)
        if word in _PRIMARY and item.state != "none":
            self.unpaired.setdefault((word, item.name), []).append(item)

    def partner(self, word, nevra):
        split = split_nevra(nevra)
        if split is None:
            return
        name, arch, _evr = split
        candidates = self.unpaired.get((_PARTNER[word], name), [])
        exact = [i for i in candidates if i.arch == arch]
        if exact:
            # The newest: an older one waiting is a killed dnf's, whose
            # partner never came.
            item = exact[-1]
        elif len(candidates) == 1 and "noarch" in (arch, candidates[0].arch):
            # The one arch change dnf makes; never across multilib arches.
            item = candidates[0]
        else:
            # Its primary was before the cursor or the floor: no event.
            return
        candidates.remove(item)
        item.partner = nevra
        if item.state == "waiting":
            item.state = "done"

    def error(self, message):
        """rpm did not make the change (F2): drop it."""
        for pattern, sides in (
            (_PREIN, _INSTALL_SIDE),
            (_UNPACK, _INSTALL_SIDE),
            (_PREUN, _REMOVE_SIDE),
        ):
            match = pattern.fullmatch(message)
            if match is None:
                continue
            package = match.group(1)
            for item in reversed(self.previous + self.current):
                if item.word not in sides or item.state in ("dropped", "none"):
                    continue
                if package in (item.name, item.nevra):
                    item.state = "dropped"
                    return
            return

    def _event(self, item):
        if item.epoch < self.floor:
            return None
        frm = None
        to = item.evr
        if item.word in _PRIMARY:
            frm = split_nevra(item.partner)[2] if item.partner else None
        elif _ACTION[item.word] == "remove":
            frm, to = item.evr, None
        key = event_key(item.logged, item.word, item.nevra, item.partner)
        return make_event(
            key,
            item.epoch,
            item.transaction,
            _ACTION[item.word],
            item.name,
            item.arch,
            frm,
            to,
        )

    def flush(self, closed):
        """Send the items at the head of the queue that are final: their
        transaction closed, or (at the end of the read) settled. False when
        the events are full."""
        while self.queue:
            item = self.queue[0]
            if item.open and not closed:
                return True
            if item.state == "waiting" or not self.settled(item.epoch):
                return True
            if item.state == "done":
                event = self._event(item)
                if event is not None and not self.events.add(event, item.run):
                    self.cut = item
                    return False
            self.queue.popleft()
        return True

    def finish(self):
        """The end of the read: a primary waiting while its transaction
        logged no change for OPEN_HOLD (by the read's clock) is sent with
        `from` null; what settled goes."""
        for item in self.current:
            if item.state == "waiting" and abs(self.now - self.last_change) > OPEN_HOLD:
                item.state = "done"
        self.flush(closed=True)

    def cursor_at(self, item):
        return _cursor_of(item.log_file, item.begin, item.epoch, item.transaction)

    def cursor(self):
        if self.queue:
            return self.cursor_at(self.queue[0])
        if self.position is None:
            return None
        log_file, end = self.position
        return _cursor_of(log_file, end, self.time or 0, self.transaction)


# --- dnf5: history --json -----------------------------------------------------


def _count(value):
    return value if _is_count(value) else None


def _transactions(run):
    """dnf5's transactions, by id: [(id, start_time, end_time, status)]."""
    rc, out, _err = run(dnf_state._dnf(5, "history", "list", "--json"))
    if rc != 0:
        raise Unreadable("history_failed")
    try:
        listing = json.loads(out)
    except ValueError:
        raise Unreadable("parse_failed")
    if not isinstance(listing, list):
        raise Unreadable("parse_failed")
    found = {}
    for entry in listing:
        if not isinstance(entry, dict):
            raise Unreadable("parse_failed")
        tid = _count(entry.get("id"))
        start = _count(entry.get("start_time"))
        end = _count(entry.get("end_time"))
        status = entry.get("status")
        if not tid or start is None or end is None or not isinstance(status, str):
            raise Unreadable("parse_failed")
        found[tid] = (tid, start, end, status)
    return [found[tid] for tid in sorted(found)]


def _details(run, ids):
    """{id: (packages [(action, nevra)], rpmdb changed, start_time,
    end_time, status)} of `history info <ids> --json`."""
    rc, out, _err = run(
        dnf_state._dnf(5, "history", "info", *(str(i) for i in ids), "--json")
    )
    if rc != 0:
        raise Unreadable("history_failed")
    try:
        listing = json.loads(out)
    except ValueError:
        raise Unreadable("parse_failed")
    if not isinstance(listing, list):
        raise Unreadable("parse_failed")
    found = {}
    for entry in listing:
        if not isinstance(entry, dict) or not isinstance(entry.get("packages"), list):
            raise Unreadable("parse_failed")
        begin = entry.get("rpmdb_version_begin")
        end = entry.get("rpmdb_version_end")
        if not isinstance(begin, str) or not isinstance(end, str):
            raise Unreadable("parse_failed")
        packages = []
        for package in entry["packages"]:
            if not isinstance(package, dict):
                raise Unreadable("parse_failed")
            action, nevra = package.get("action"), package.get("nevra")
            if not isinstance(action, str) or not isinstance(nevra, str):
                raise Unreadable("parse_failed")
            # Only the action and the nevra: never the reason, the
            # repository or anything else of the transaction.
            packages.append((action, nevra))
        start = _count(entry.get("start_time"))
        finished = _count(entry.get("end_time"))
        status = entry.get("status")
        if start is None or finished is None or not isinstance(status, str):
            raise Unreadable("parse_failed")
        found[_count(entry.get("id"))] = (
            packages,
            begin != end,
            start,
            finished,
            status,
        )
    if any(i not in found for i in ids):
        # Gone between the two commands: read again next time.
        raise Unreadable("parse_failed")
    return found


class Installed:
    """The installed packages an Error transaction is judged against (F3):
    the `rpm -qa` with INSTALLTIME this read already holds (step 1's, which
    step 2 reuses), with the time just before it ran; when that read failed,
    one `rpm -qa` of step 3's own, run only when asked (a batch holding an
    Error transaction whose rpmdb changed)."""

    def __init__(self, packages=None, taken_at=None):
        self.packages = packages
        self.taken_at = taken_at
        self._ran = False

    def get(self, run):
        """(rows, taken_at): rows None when rpm cannot be read."""
        if self.packages is None and not self._ran:
            self._ran = True
            taken_at = dnf_state._now()
            rc, out, _err = run(["rpm", "-qa", "--qf", dnf_state.RPM_QA_QF])
            rows = dnf_state.parse_rpm_qa(out) if rc == 0 else None
            if rows is not None:
                self.packages, self.taken_at = rows, taken_at
        return self.packages, self.taken_at


def _proven(rows, start, end):
    """{(name, arch, evr)} of the packages rpm shows installed with an
    INSTALLTIME inside [start, end], their evr as dnf spells it."""
    return {
        (name, arch, dnf_state._dnf_evr(evr))
        for name, arch, evr, installed_at in rows
        if start <= installed_at <= end
    }


def transaction_events(start_time, packages, proven=None):
    """The events of a dnf5 transaction, in its package order: each
    Upgrade, Downgrade and Reinstall with the Replaced of its name and arch
    (else of its name when only one could be and one side is noarch); a
    Replaced no primary takes
    is a removal (an obsoleted package). proven (an Error transaction, F3):
    only the install-side entries rpm proves, never a removal."""
    logged = str(start_time)
    items = []
    for action, nevra in packages:
        if (
            action not in _DNF5_PRIMARY
            and action not in _DNF5_SINGLE
            and action != _DNF5_PARTNER
        ):
            # An action word dnf5 may add later: no change of ours.
            continue
        split = split_nevra(nevra)
        if split is None:
            # A known action without a package we can read: skipped, its
            # partner would read as a removal (p3/outside-voice#4). The read
            # is null, the cursor kept, as one bad `rpm -qa` row does.
            raise Unreadable("parse_failed")
        items.append([action, nevra, split, None, False])
    primaries = [i for i in items if i[0] in _DNF5_PRIMARY]
    partners = [i for i in items if i[0] == _DNF5_PARTNER]
    # The exact arch first, over every Replaced, then the name alone only
    # for the one arch change dnf makes, to or from noarch, never across
    # multilib arches (F3, p2/outside-voice#8).
    for item in partners:
        name, arch, _evr = item[2]
        exact = [
            p for p in primaries if p[3] is None and p[2][0] == name and p[2][1] == arch
        ]
        if exact:
            exact[0][3] = item
            item[4] = True
    for item in partners:
        if item[4]:
            continue
        name, arch, _evr = item[2]
        free = [p for p in primaries if p[3] is None and p[2][0] == name]
        if len(free) == 1 and "noarch" in (arch, free[0][2][1]):
            free[0][3] = item
            item[4] = True
    events = []
    for action, nevra, split, partner, paired in items:
        if paired:
            continue
        name, arch, evr = split
        partner_nevra = None
        if action in _DNF5_PRIMARY:
            kind, frm, to = _DNF5_PRIMARY[action], None, evr
            if partner is not None:
                partner_nevra, frm = partner[1], partner[2][2]
        elif action == "Install":
            kind, frm, to = "install", None, evr
        else:
            # Remove, and a Replaced no primary took.
            kind, frm, to = "remove", evr, None
        if proven is not None and (kind == "remove" or split not in proven):
            continue
        key = event_key(logged, action, nevra, partner_nevra)
        events.append(
            make_event(key, start_time, start_time, kind, name, arch, frm, to)
        )
    return events


class _Hold(Exception):
    """This transaction cannot be judged yet: the cursor stops before it."""


class Dnf5History(_EventLog):
    """dnf5's events, from its history."""

    DNF_VERSION = 5
    SOURCE = "dnf5 history"

    def _read(self, now, run):
        transactions = _transactions(run)
        if not transactions:
            return [], False, None
        first_start = transactions[0][1]
        newest_id = transactions[-1][0]
        cursor = self._cursor()
        floor = now - BACKFILL
        # The transactions after the cursor's; with `sent`, the cursor's
        # own past the event of that key (a read cut inside it).
        todo, resume = transactions, None
        if cursor is not None:
            known = {t[0]: t[1] for t in transactions}
            if (
                cursor["first_start_time"] == first_start
                and known.get(cursor["id"]) == cursor["start_time"]
            ):
                if cursor["sent"] is None:
                    todo = [t for t in transactions if t[0] > cursor["id"]]
                else:
                    todo = [t for t in transactions if t[0] >= cursor["id"]]
                    resume = (cursor["id"], cursor["sent"])
            else:
                # A rebuilt database: from the cursor's time (that second's
                # events repeat under their keys).
                floor = _floor_from(floor, cursor["start_time"], now)
        # The finished transactions of the window: their packages are read,
        # INFO_BATCH ids per command, as the loop reaches them.
        wanted = [t[0] for t in todo if t[2] and t[1] >= floor]
        events = _Events(self.newest)
        details = {}
        position = None
        for tid, start, end, status in todo:
            if not end or status == "Started":
                if tid == newest_id:
                    # Running: read again next time (R2).
                    break
                # A later transaction ran: this one died. Passed.
            elif start >= floor:
                if tid not in details:
                    at = wanted.index(tid)
                    batch_end = at + INFO_BATCH
                    try:
                        details = _details(run, wanted[at:batch_end])
                    except dnf_state.DnfStateError as e:
                        if at == 0 or e.reason != "timeout":
                            raise
                        # A later batch out of time: what the earlier ones
                        # gave goes, truncated, and the drain reads on from
                        # there (p3/outside-voice#3). The first one fails
                        # the read (null).
                        if self.newest:
                            return events.shown()[0], True, None
                        cursor_out = _history_cursor(*position, first_start, None)
                        return events.items, True, cursor_out
                packages, changed, info_start, end, status = details[tid]
                if info_start != start or not end or status == "Started":
                    # Not the transaction listed (an id reused by a history
                    # rebuilt between the two commands), or one info calls
                    # running though the list said finished: read again
                    # next time. Otherwise info's end and status, the
                    # fresher read (p2/outside-voice#6).
                    raise Unreadable("parse_failed")
                try:
                    built = self._judge(
                        run, status, start, end, (packages, changed), now
                    )
                except _Hold:
                    break
                skip = (
                    _resume_at(built, resume[1]) if resume and resume[0] == tid else 0
                )
                for done, event in enumerate(built[skip:], start=skip):
                    if not events.add(event, tid):
                        if done:
                            last = built[done - 1]["key"]
                            cursor_out = _history_cursor(tid, start, first_start, last)
                        else:
                            # Nothing of it sent: past the transaction before.
                            cursor_out = _history_cursor(*position, first_start, None)
                        return events.items, True, cursor_out
            position = (tid, start)
        if self.newest:
            shown, truncated = events.shown()
            return shown, truncated, None
        if position is None:
            # Nothing passed (none new, or the next one held).
            return events.items, False, None
        return events.items, False, _history_cursor(*position, first_start, None)

    def _judge(self, run, status, start, end, detail, now):
        """The events of a finished transaction: an Ok one's all (E29); an
        Error one whose rpmdb changed, its install-side entries rpm proves
        (F3); any other none."""
        packages, changed = detail
        if status == "Ok":
            return transaction_events(start, packages)
        if status != "Error" or not changed:
            return []
        if end > now + OPEN_HOLD:
            # Dated past the clock by more than OPEN_HOLD (the clock moved
            # back): no rpm read can come after its end before the clock
            # catches up, and holding it would hold every later
            # transaction. Passed with no event (p2/outside-voice#7).
            if start not in self._ahead_logged:
                if len(self._ahead_logged) >= MAX_EVENTS:
                    self._ahead_logged.clear()
                self._ahead_logged.add(start)
                log(
                    "dnf_events: an Error transaction dated ahead of the "
                    "clock passed with no event",
                    "error",
                )
            return []
        rows, taken_at = self._installed.get(run)
        if not rows:
            # rpm cannot be read: unknown (null, logged), never a silent
            # hold that would keep every later transaction unsent. An empty
            # listing is no answer either: every rpmdb lists rpm itself
            # (p3/targeted#1/2#1).
            raise Unreadable("rpm_unreadable")
        if taken_at is None or int(taken_at) <= end:
            # An rpm read taken before the transaction ended: it is judged
            # on a later read (precision 1).
            raise _Hold()
        return transaction_events(start, packages, _proven(rows, start, end))


def _resume_at(built, sent):
    """The index past the event keyed `sent`; 0 when it is no longer among
    them (an Error transaction's proven set shrank: the keys drop what is
    sent again, nothing is skipped)."""
    for index, event in enumerate(built):
        if event["key"] == sent:
            return index + 1
    return 0


def _history_cursor(tid, start, first_start, sent):
    return {
        "version": CURSOR_VERSION,
        "dnf_version": 5,
        "id": tid,
        "start_time": start,
        "first_start_time": first_start,
        "sent": sent,
    }
