"""Reads the journal for log_lines.py: one journalctl for all the services,
stopped as soon as its reader has enough. While it waits, a second one may be
asked for the date of an entry that is too long.

A journalctl is a child of its own, at the lowest priority. It writes into a
pipe that is read piece by piece, so one that has a lot to say waits, and what
is held here is one entry. It is killed when its reader leaves it, and when it
says nothing for SILENCE seconds. One that the kernel holds is left, and none
is started beside it.

The service of an entry is read from the entry itself, from the fields that
journald writes and no program can: `journalctl -u nginx` also gives what
other services wrote about nginx.
"""

import json
import os
import re
import select
import shutil
import subprocess
import time
from datetime import datetime, timezone
from itertools import chain, islice
from typing import NamedTuple, Optional

from fivenines_agent.logs import journal_key, journal_source
from fivenines_agent.subprocess_utils import get_clean_env

# An entry longer than this, as journalctl writes it, is not read: LOST stands
# for it. A megabyte that is not UTF-8 takes up to five, a number per byte.
ENTRY_MAX_BYTES = 6_000_000
NAME_CHARS = 1025  # of a program's name, which it chose; more is never read
PIECE_BYTES = 65536
SILENCE = 60
WHOLE_TRIES = 3  # after which --output-fields is not tried any more
LOOK = 0.25  # seconds between two looks at whether to stop
KILL_WAIT = 2

FIELDS = (
    "MESSAGE,PRIORITY,SYSLOG_IDENTIFIER,_COMM,_PID,_SYSTEMD_UNIT,UNIT,CONTAINER_ID,"
    "_STREAM_ID,_LINE_BREAK,CONTAINER_PARTIAL_MESSAGE"
)

# What is asked of an entry whose place alone counts, whoever wrote it, and of
# which line it is a part.
PLACE_FIELDS = "_BOOT_ID,_PID,_STREAM_ID,CONTAINER_ID,PRIORITY"

# journald before systemd 235 cuts a line of a program's output at so many
# bytes and says nothing of it. It takes the blanks at both ends away.
OLD_LINE_BYTES = 2048
OLD_LINE_BLANKS = 128

_BOOT_RE = re.compile(rb"[0-9a-f]{32}")

LOST = object()


class JournalError(Exception):
    """The journal cannot be read now. Its text quotes nothing of an entry."""


class TooLong(JournalError):
    """The entry that was asked for is there, and too long for its place to be
    read: journalctl of before systemd 236 gives it whole."""


class Moment(NamedTuple):
    """When something was, by the machine's clock, which can be set, and by the
    one of its boot, which cannot."""

    t: int  # microseconds
    boot: str
    up: Optional[int]  # microseconds since that boot

    @property
    def set(self):
        """When its boot began, by the machine's clock as it was set then."""
        return self.t - self.up


class Place(NamedTuple):
    """Right after an entry; without a cursor, in a journal that is empty, at
    *up* of that *boot*."""

    cursor: Optional[str]
    t: int  # microseconds, the machine's clock
    boot: str = ""
    up: Optional[int] = None
    # What was read of that microsecond. Two files of the journal can each have
    # an entry of one, and journalctl then gives both from either cursor on.
    same: frozenset = frozenset()

    def moment(self):
        return Moment(self.t, self.boot, self.up)

    def then(self, entry):
        """The place after *entry*, the next one that was read."""
        place = entry.place()
        if (self.boot, self.up) == (entry.boot, entry.up):
            place = place._replace(same=self.same | {self.cursor} | place.same)
        return place

    def is_of(self, entry):
        """Whether it is the place of *entry*. An entry gets another number
        when journald moves it from the memory to the disk."""
        number = r"\As=[0-9a-f]+;i=[0-9a-f]+;"
        same = [re.sub(number, "", one or "") for one in (self.cursor, entry.cursor)]
        return bool(same[0]) and same[0] == same[1]


class Entry(NamedTuple):
    cursor: str
    t: int
    # When it was written, on time.monotonic(): a clock set forward or back
    # makes no entry of this boot late.
    born: float
    unit: str
    priority: Optional[int]
    ident: str
    pid: Optional[int]
    source: tuple
    text: str
    boot: str
    up: Optional[int]
    stream: tuple  # what a line in several entries is told by
    broken: bool  # whether the next one of its stream goes on with its line

    def moment(self):
        return Moment(self.t, self.boot, self.up)

    @property
    def set(self):
        """When its boot began, by the machine's clock as it was set then."""
        return max(1, self.t - (self.up or 0))

    def place(self):
        return Place(self.cursor, self.t, self.boot, self.up, frozenset([self.cursor]))

    def number(self):
        """(which count journald numbered it in, its number)."""
        said = re.match(r"s=([0-9a-f]+);i=([0-9a-f]+);", self.cursor)
        return (said[1], int(said[2], 16)) if said else ("", 0)


class File(NamedTuple):
    """A file of the journal's, as `journalctl --header` tells of it. journald
    writes in several at once, one for the system and one for each user, and
    numbers the entries of a directory in one count."""

    folder: str
    writes: str  # whose entries it holds: "system", "user-1000"
    numbered: str  # in which count
    # None: nothing was ever deleted before its first entry.
    head: Optional[int]
    tail: int
    head_t: Optional[int]  # microseconds, None while it is empty
    id: str


def _header_date(value):
    """The date of a header, in microseconds. Before systemd 239 it is given to
    the second: the end of that one."""
    exact = re.search(r"\(([0-9a-f]+)\)\Z", value)
    if exact:
        return int(exact[1], 16) or None
    said = re.search(r"\d{4}-\d\d-\d\d \d\d:\d\d:\d\d", value)
    if not said:
        return None
    date = datetime.strptime(said[0], "%Y-%m-%d %H:%M:%S")
    return int(date.replace(tzinfo=timezone.utc).timestamp() + 1) * 1_000_000


def read_file(said):
    """The File that the lines of one header tell of, None when they do not."""
    path, count = said.get("file path", ""), said.get("sequential number id", "")
    numbers = [
        re.match(r"\d+", said.get(f"{end} sequential number", ""))
        for end in ("head", "tail")
    ]
    file_id = said.get("file id")
    if None in numbers or not count or not file_id or "/" not in path:
        return None
    head, tail = (int(number[0]) for number in numbers)
    folder, name = path.rsplit("/", 1)
    # One that goes on after another keeps its count, and is empty at first.
    first = count == file_id or head == 1
    return File(
        folder=folder,
        writes=re.split("@|\\.journal", name)[0],
        numbered=count,
        head=None if first else head or tail + 1,
        tail=tail,
        head_t=_header_date(said.get("head realtime timestamp", "")),
        id=file_id,
    )


def span(*moments):
    """From when to when all of these were, whichever way the clock was set
    between them: those of one boot are each told by the clock of the others
    too."""
    times = [moment.t for moment in moments]
    for one in moments:
        for other in moments:
            if one.boot and one.boot == other.boot and None not in (one.up, other.up):
                t = one.t + other.up - one.up
                if abs(t - other.t) > 1_000_000:
                    times.append(t)
    return max(1, min(times)), max(times)


def _boot_id():
    try:
        with open("/proc/sys/kernel/random/boot_id", encoding="ascii") as file:
            return file.read().strip().replace("-", "")
    except (OSError, ValueError):
        return ""


def _number(value):
    """A number as journalctl writes one, a string of digits, else None."""
    if isinstance(value, str) and value.isascii() and value.isdigit():
        return int(value[:20])
    return None


def _text(value):
    """What a field holds: a string, the bytes of one that is not UTF-8, or,
    for a field given several times, a list of these, of which the first."""
    if isinstance(value, list) and value and not isinstance(value[0], int):
        value = value[0]
    if isinstance(value, list):
        try:
            return bytes(value).decode("utf-8", errors="replace")
        except (TypeError, ValueError):
            return ""
    return value if isinstance(value, str) else ""


def _service(fields):
    """The service an entry is of. What systemd itself says of a service, that
    it started or failed, is that service's."""
    if fields.get("_PID") == "1" and isinstance(fields.get("UNIT"), str):
        return fields["UNIT"]
    unit = fields.get("_SYSTEMD_UNIT")
    return unit if isinstance(unit, str) else ""


def _is_broken(fields, text, marked):
    """Whether the next entry goes on with the line of this one. *marked*: this
    systemd says so."""
    if fields.get("_LINE_BREAK") in ("line-max", "pid-change"):
        return True
    if fields.get("CONTAINER_PARTIAL_MESSAGE") == "true":
        return True
    if marked or fields.get("_TRANSPORT") != "stdout":
        return False
    # U+FFFD stands for the bytes of a character that was cut.
    size = len(text.encode("utf-8", errors="replace"))
    return OLD_LINE_BYTES - OLD_LINE_BLANKS <= size <= OLD_LINE_BYTES + 8


def _stream(fields):
    if isinstance(fields.get("_STREAM_ID"), str):
        return (journal_key(fields["_STREAM_ID"]),)
    container = fields.get("CONTAINER_ID")
    if container is None:
        return (journal_key(fields.get("_PID")),)
    # What a container writes on its two outputs differs by this alone.
    return journal_key(container), journal_key(fields.get("PRIORITY"))


def read_entry(line, boot_id, marked=True):
    """The Entry of a line of journalctl's, None for a line that is none."""
    try:
        fields = json.loads(line)
    except (ValueError, RecursionError):
        return None
    if not isinstance(fields, dict):
        return None
    cursor = fields.get("__CURSOR")
    t = _number(fields.get("__REALTIME_TIMESTAMP"))
    if not isinstance(cursor, str) or t is None:
        return None
    now = time.monotonic()
    since_boot = _number(fields.get("__MONOTONIC_TIMESTAMP"))
    if since_boot is not None and fields.get("_BOOT_ID") == boot_id:
        born = since_boot / 1e6
    else:
        born = now - (time.time() - t / 1e6)
    priority = _number(fields.get("PRIORITY"))
    name = _text(fields.get("SYSLOG_IDENTIFIER"))[:NAME_CHARS]
    text = _text(fields.get("MESSAGE"))
    boot = fields.get("_BOOT_ID")
    return Entry(
        cursor=cursor,
        t=t,
        born=min(born, now),
        unit=_service(fields),
        priority=priority if priority is not None and priority <= 7 else None,
        ident=name or _text(fields.get("_COMM"))[:NAME_CHARS],
        pid=_number(fields.get("_PID")),
        source=journal_source(fields),
        text=text,
        boot=boot if isinstance(boot, str) else "",
        up=since_boot,
        stream=_stream(fields),
        broken=_is_broken(fields, text, marked),
    )


def _of_boot(boot):
    return [f"_BOOT_ID={boot}"] if boot else []


def _matches(units, boot, *more):
    """What journalctl is asked for: what these services wrote in *boot*, and
    what systemd says of them there. Two values of one field are an "or"."""
    return [
        *(f"_SYSTEMD_UNIT={unit}" for unit in units),
        *_of_boot(boot),
        *more,
        "+",
        "_PID=1",
        *(f"UNIT={unit}" for unit in units),
        *_of_boot(boot),
        *more,
    ]


class Journal:
    def __init__(self, stopping):
        self._stopping = stopping
        self._boot_id = _boot_id()
        # A journalctl killed and not dead yet.
        self._stuck = None
        # How many times in a row it answered without --output-fields alone:
        # before systemd 236 it does not know it.
        self._whole = 0

    def now(self):
        t, up = time.time_ns() // 1000, round(time.monotonic() * 1e6)
        return Moment(t, self._boot_id, up)

    def back(self):
        """The entries of this boot, whoever wrote them, the last one first.
        Only their places are used."""
        return self._read(["-r", *_of_boot(self._boot_id)], PLACE_FIELDS)

    def last_of(self, boot):
        """The last entry left of *boot*, None when there is none."""
        return self._one(["-n", "1", *_of_boot(boot)])

    def boots(self):
        """The boots that the journal has entries of, in no order."""
        lines = self._run(["-F", "_BOOT_ID"], None)
        said = [line for line in lines if line is not LOST]
        return [line.decode() for line in said if _BOOT_RE.fullmatch(line)]

    def files(self):
        """The Files that the journal has now."""
        files, said = [], {}
        for line in chain(self._run(["--header"], None), [b"File path: "]):
            if line is LOST:
                continue
            name, _, value = line.decode("utf-8", errors="replace").partition(":")
            if name.lower() == "file path":
                files.append(read_file(said))
                said = {}
            said[name.lower()] = value.strip()
        return [file for file in files if file is not None]

    # One boot at a time: between two, only the machine's clock would tell
    # journalctl which entry comes after which.

    def first_from(self, cursor, boot):
        """The entry of *cursor*, or, when the machine deleted it, the first
        one of *boot* left after it, whoever wrote it. The first one of all
        without a cursor."""
        start = [f"--cursor={cursor}"] if cursor else []
        return self._one([*start, *_of_boot(boot)])

    def is_first(self, place, units, boot):
        """Whether the first entry too long to be read that after() finds is
        that of *place*."""
        entries = self._read(self._from(place, units, boot), PLACE_FIELDS)
        try:
            for entry in entries:
                if entry is LOST or place.is_of(entry):
                    return entry is not LOST
                if entry.cursor not in place.same:
                    return False
        except JournalError:
            pass
        finally:
            entries.close()
        return False

    def passed(self, place, units, count, boot):
        """The *count* entries of *units* right after *place*, for those that
        are too long to be read: when they were written, and what line each is
        a part of. [] when nobody can say: journalctl of before systemd 236
        gives them whole."""
        entries = self.after(place, units, boot, PLACE_FIELDS)
        passed = []
        try:
            for entry in islice(entries, count):
                if entry is LOST:
                    return []
                passed.append(entry)
        except JournalError:
            return []
        finally:
            entries.close()
        return passed

    def after(self, place, units, boot, fields=FIELDS):
        """The entries of *units* in *boot* after *place*."""
        entries = self._read(self._from(place, units, boot), fields)
        own = place.cursor is None
        try:
            for entry in entries:
                if entry is LOST:
                    if not own:
                        own = True
                        if self.is_first(place, units, boot):
                            continue
                elif not own and place.is_of(entry):
                    # Whatever its number. Only once, for another entry can say
                    # the same at the same time.
                    own = True
                    continue
                elif entry.cursor in place.same:
                    continue
                yield entry
        finally:
            entries.close()

    @staticmethod
    def _from(place, units, boot):
        start = [f"--cursor={place.cursor}"] if place.cursor else []
        return [*start, *_matches(units, boot)]

    def before(self, cursor, units, boot, *more):
        """The entries of *units* up to that of *cursor*, the last one first,
        *more*: with these fields."""
        return self._read(self._back_from(cursor, units, boot, *more))

    def places_before(self, cursor, units, boot, *more):
        """The same ones, for those that are too long to be read: what line
        each is a part of."""
        return self._read(self._back_from(cursor, units, boot, *more), PLACE_FIELDS)

    @staticmethod
    def _back_from(cursor, units, boot, *more):
        return ["-r", f"--cursor={cursor}", *_matches(units, boot, *more)]

    def _one(self, args):
        entries = self._read(args, PLACE_FIELDS)
        try:
            entry = next(entries, None)
        finally:
            entries.close()
        if entry is LOST:
            raise TooLong("an entry whose place cannot be read")
        return entry

    def _read(self, args, fields=FIELDS):
        """The entries that journalctl gives, LOST for one too long. To close
        it kills journalctl."""
        lines = self._lines(args, fields)
        try:
            for line, some in lines:
                entry = line
                if line is not LOST:
                    entry = read_entry(line, self._boot_id, some)
                if entry is not None:
                    yield entry
        finally:
            lines.close()

    def _lines(self, args, fields):
        """(a line, whether journalctl was asked for these fields)."""
        whole, given = self._whole, False
        try:
            for line in self._run(args, fields if whole < WHOLE_TRIES else None):
                given = True
                if whole < WHOLE_TRIES:
                    self._whole = 0
                yield line, whole < WHOLE_TRIES
            return
        except JournalError:
            if given or whole >= WHOLE_TRIES or self._stopping():
                raise
        for line in self._run(args, None):
            self._whole = whole + 1
            yield line, False

    def _run(self, args, fields):
        if self._stuck is not None:
            if self._stuck.poll() is None:
                raise JournalError("an earlier journalctl does not end")
            self._stuck = None
        nice = shutil.which("nice")
        command = [nice, "-n", "19"] if nice else []
        command += ["journalctl", "--no-pager", "-q", "-a", "-o", "json"]
        env = get_clean_env()
        env["TZ"] = "UTC"  # the dates of --header
        if fields:
            command.append(f"--output-fields={fields}")
        try:
            child = subprocess.Popen(
                command + args,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                env=env,
            )
        except OSError as e:
            raise JournalError(f"journalctl: {type(e).__name__}") from e
        try:
            yield from self._split(child.stdout)
            code = child.wait(KILL_WAIT)
            if code:
                raise JournalError(f"journalctl ended with {code}")
        except subprocess.TimeoutExpired as e:
            raise JournalError("journalctl does not end") from e
        finally:
            self._end(child)

    def _end(self, child):
        child.stdout.close()
        if child.poll() is None:
            child.kill()
            try:
                child.wait(KILL_WAIT)
            except subprocess.TimeoutExpired:
                self._stuck = child

    def _split(self, pipe):
        """Its lines, LOST for one over ENTRY_MAX_BYTES."""
        ready = select.poll()
        ready.register(pipe, select.POLLIN)
        parts, size = [], 0
        heard = time.monotonic()
        while True:
            if self._stopping():
                raise JournalError("the agent stops")
            if not ready.poll(LOOK * 1000):
                if time.monotonic() - heard > SILENCE:
                    raise JournalError(f"journalctl said nothing for {SILENCE}s")
                continue
            piece = os.read(pipe.fileno(), PIECE_BYTES)
            if not piece:
                return
            first, *others = piece.split(b"\n")
            size += len(first)
            if size <= ENTRY_MAX_BYTES:
                parts.append(first)
            else:
                parts.clear()
            if others:
                yield b"".join(parts) if size <= ENTRY_MAX_BYTES else LOST
                yield from others[:-1]
                parts, size = [others[-1]], len(others[-1])
            # The time its reader took is no silence of journalctl's.
            heard = time.monotonic()
