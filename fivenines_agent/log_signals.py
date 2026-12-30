"""Counts the errors and warnings that the services logged in the last window,
with a masked sample of the most frequent ones: `data["logs"]`.

Two journalctl at most for all the services, run on the collection loop:

    1. the warnings and errors of every service, without their text. It gives
       the counts, and tells which services have any: the others are silent.
    2. every line of those services alone. A trace can go on, and a private key
       begin, in lines that are neither: the counts of a service that is read
       to the end are those of its traces, not of their lines.

Each has READ_SECONDS. Both are read as a stream: each line is given to its
service, masked with what that service wrote before and counted, and only the
errors that differ are held, HELD_MAX bytes of them at most.

What was not read whole says `truncated`: on the block, the counts cover only
the first `window_s` seconds; on a service, its counts are whole and its
samples come from a part of its lines, or some were left out. A service that
was not read is not in `units`; a silent one is, with two zeros.
"""

import json
import os
import select
import subprocess
import sys
import time
from collections import Counter
from contextlib import closing

from fivenines_agent import journal_policy
from fivenines_agent.debug import log
from fivenines_agent.logs import (
    MAX_EXCERPT,
    SEVERITY_RANK,
    Assembler,
    KeyLines,
    entry_message,
    fingerprint,
    journal_source,
    redact_excerpt,
    severity_from_priority,
)
from fivenines_agent.subprocess_utils import get_clean_env

DEFAULT_WINDOW = 60  # seconds, when the server sends none that can be used
READ_SECONDS = 3  # for each of the two
SAMPLE_SECONDS = 1  # to mask the samples, once all is read
KILL_WAIT = 1
SERVICE_LINES = 5000  # of one service, in the second read
SERVICE_HELD = 2_000_000  # bytes of its text, so that one leaves room to others
HELD_MAX = 32_000_000
LINE_MAX_BYTES = 1_000_000  # as journalctl writes it; a longer one is not read
PIECE_BYTES = 65536
TOP_FINGERPRINTS = 20  # of one service
SAMPLES_MAX_BYTES = 256 * 1024  # of all of them, as JSON

# What tells whose an entry is.
_OWNER = (
    "_SYSTEMD_UNIT,_SYSTEMD_SLICE,_PID,UNIT,_UID,OBJECT_SYSTEMD_UNIT,"
    "MESSAGE_ID,COREDUMP_UNIT"
)
_COUNTED = f"PRIORITY,{_OWNER}"
_READ = f"MESSAGE,SYSLOG_IDENTIFIER,CONTAINER_ID,{_COUNTED}"
_COREDUMP = "fc2e22bc6ee647b6b90729ab34a250b1"  # the MESSAGE_ID of a crash

_stuck = None  # a journalctl that was killed and has not ended
_said: set = set()  # what the log was told and still holds


class Unread(Exception):
    """The journal cannot be read. Its text quotes nothing of an entry."""


class OutOfTime(Exception):
    pass


def _say_once(what, message):
    if what not in _said:
        _said.add(what)
        log(f"log signals: {message}", "error")


class _Service:
    """What is known of one service."""

    def __init__(self):
        # By the first read: its lines, each one alone.
        self.lines = {"error": 0, "warn": 0}
        # By the second one, traces put together.
        self.counts = {"error": 0, "warn": 0}
        self.is_whole = False  # whether the second one read it to the end
        self.held = 0
        self._read = 0
        self._kept = 0
        self._keys = KeyLines()
        self._assembler = Assembler()
        self._fingerprints = {}
        self._groups = {}

    @property
    def was_read(self):
        return self._read > 0

    def is_full(self):
        return self._read >= SERVICE_LINES or self.held >= SERVICE_HELD

    def read(self, entry):
        self._read += 1
        message = entry_message(entry)
        if not message:
            return
        line = {"priority": entry.get("PRIORITY"), "message": message}
        # Before the assembly: a key is written by one program, a line an entry.
        line["hidden"] = self._keys.hidden(journal_source(entry), message)
        self._count(self._assembler.add(line))
        self.held = self._kept + sys.getsizeof(self._assembler.group["message"])

    def close(self):
        """Nothing goes on with its last line."""
        self._count(self._assembler.group)

    def _count(self, group):
        if group is None:
            return
        severity = severity_from_priority(group["priority"])
        if severity not in self.counts:
            return
        self.counts[severity] += 1
        message = group["message"]
        fp = self._fingerprints.get(message)
        if fp is None:
            # Once per text: a line that comes back pays for it once.
            fp = self._fingerprints[message] = fingerprint(message)
            self._kept += sys.getsizeof(message)
        known = self._groups.get(fp)
        if known is None:
            self._groups[fp] = {**group, "fp": fp, "count": 1, "severity": severity}
            return
        known["count"] += 1
        if SEVERITY_RANK[severity] > SEVERITY_RANK[known["severity"]]:
            known["severity"] = severity

    def top(self):
        groups = sorted(self._groups.values(), key=lambda g: g["count"], reverse=True)
        return groups[:TOP_FINGERPRINTS]


def _sample(group):
    text = redact_excerpt(group["message"], MAX_EXCERPT, group.get("hidden"))
    return {**{key: group[key] for key in ("fp", "count", "severity")}, "sample": text}


def _owners(entry):
    """The units that `journalctl -u` gives an entry for: the one that wrote
    it, the one systemd or another program of root's says something of, the one
    that crashed."""
    fields = ["_SYSTEMD_UNIT", "_SYSTEMD_SLICE"]
    if entry.get("_PID") == "1":
        fields.append("UNIT")
    if entry.get("_UID") == "0":
        fields.append("OBJECT_SYSTEMD_UNIT")
        if _COREDUMP in _values(entry, "MESSAGE_ID"):
            fields.append("COREDUMP_UNIT")
    return {value for field in fields for value in _values(entry, field)}


def _values(entry, field):
    """A program can write one field several times."""
    value = entry.get(field)
    values = value if isinstance(value, list) else [value]
    return [value for value in values if isinstance(value, str)]


def _run(args, deadline):
    """The lines that journalctl writes."""
    global _stuck
    if _stuck is not None and _stuck.poll() is None:
        raise Unread("an earlier journalctl does not end")
    _stuck = None
    command = ["journalctl", "--no-pager", "-q", "-o", "json", *args]
    try:
        child = subprocess.Popen(
            command,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env=get_clean_env(),
        )
    except OSError as e:
        raise Unread(f"journalctl: {type(e).__name__}") from e
    try:
        yield from _split(child.stdout, deadline)
        code = child.wait(max(0, deadline - time.monotonic()) + KILL_WAIT)
        if code:
            raise Unread(f"journalctl ended with {code}")
    except subprocess.TimeoutExpired as e:
        raise OutOfTime from e
    finally:
        child.stdout.close()
        if child.poll() is None:
            child.kill()
            try:
                child.wait(KILL_WAIT)
            except subprocess.TimeoutExpired:
                _stuck = child


def _split(pipe, deadline):
    ready = select.poll()
    ready.register(pipe, select.POLLIN)
    parts, size = [], 0
    while True:
        left = deadline - time.monotonic()
        if left <= 0 or not ready.poll(left * 1000):
            raise OutOfTime
        piece = os.read(pipe.fileno(), PIECE_BYTES)
        if not piece:
            return
        first, *others = piece.split(b"\n")
        size += len(first)
        parts = [*parts, first] if size <= LINE_MAX_BYTES else []
        if others:
            for line in (b"".join(parts), *others[:-1]):
                yield line
                # Its reader takes time too.
                if time.monotonic() > deadline:
                    raise OutOfTime
            parts, size = [others[-1]], len(others[-1])


def _entry(line):
    try:
        entry = json.loads(line)
    except ValueError:
        return None
    return entry if isinstance(entry, dict) else None


def _entries(args, units, fields, deadline):
    """The entries of *units*, those that this machine lets the agent read."""
    allowed = [unit for unit in units if journal_policy.unit_allowed(unit)]
    if not allowed:
        return
    args = [*args, *(word for unit in allowed for word in ("-u", unit))]
    given = False
    # journalctl of before systemd 236 refuses the first way.
    for more in ([f"--output-fields={fields}"], []):
        try:
            with closing(_run([*more, *args], deadline)) as lines:
                for line in lines:
                    given = True
                    entry = _entry(line)
                    if entry:
                        yield entry
            return
        except Unread:
            if given or not more:
                raise


def _count_lines(services, since, until):
    """The first read. Returns the services that have a warning or an error,
    and None, or how many whole seconds were read when there was no time for
    all: what came after them is not counted."""
    found, second = {}, 0
    pending = Counter()  # of the second being read

    def count():
        for (name, severity), lines in pending.items():
            found[name] = services[name]
            if severity in found[name].lines:
                found[name].lines[severity] += lines
        pending.clear()

    args = [f"--since=@{since}", f"--until=@{until:.6f}", "-p", "4"]
    deadline = time.monotonic() + READ_SECONDS
    try:
        for entry in _entries(args, services, _COUNTED, deadline):
            at = int(entry["__REALTIME_TIMESTAMP"]) // 1_000_000 - since
            if at > second:
                count()
                second = at
            severity = severity_from_priority(entry.get("PRIORITY"))
            for name in _owners(entry) & services.keys():
                pending[name, severity] += 1
    except OutOfTime:
        return found, second
    count()
    return found, None


def _read_lines(services, since, until):
    """The second read. Each service is read up to its own limit; the others
    then go on from there without it."""
    left, start, held = dict(services), f"--since=@{since}", 0
    deadline = time.monotonic() + READ_SECONDS
    while left:
        full = []
        args = [start, f"--until=@{until:.6f}"]
        with closing(_entries(args, left, _READ, deadline)) as entries:
            for entry in entries:
                owners = _owners(entry) & left.keys()
                full = [name for name in owners if left[name].is_full()]
                if full:
                    # Given again, for its other owners.
                    start = f"--cursor={entry['__CURSOR']}"
                    break
                for name in owners:
                    service = left[name]
                    before = service.held
                    service.read(entry)
                    held += service.held - before
                if held > HELD_MAX:
                    return
        if not full:
            for service in left.values():
                service.is_whole = service.was_read
            return
        for name in full:
            del left[name]


def _choose_samples(units):
    """The samples of each of *units* (the server's name, its service), and
    those that miss some. The most frequent error of each comes first, then the
    second one of each."""
    samples, short = {unit: [] for unit, _ in units}, set()
    deadline = time.monotonic() + SAMPLE_SECONDS
    ranked = []
    for service in {id(service): service for _, service in units}.values():
        if time.monotonic() > deadline:
            service.is_whole = False
        else:
            service.close()
    for unit, service in units:
        for rank, group in enumerate(service.top()):
            ranked.append((rank, -group["count"], len(ranked), unit, group))
    size = 0
    for *_, unit, group in sorted(ranked):
        if size < SAMPLES_MAX_BYTES and time.monotonic() <= deadline:
            sample = _sample(group)
            size += len(json.dumps(sample))
            if size <= SAMPLES_MAX_BYTES:
                samples[unit].append(sample)
                continue
        size = SAMPLES_MAX_BYTES
        short.add(unit)
    return samples, short


def _report(service, samples, is_short):
    # A service that was not read to the end has the first read's counts: a
    # trace then counts for as many as it has lines that are errors.
    counts = service.counts if service.is_whole else service.lines
    report = {
        "error_rate": counts["error"],
        "warn_rate": counts["warn"],
        "fingerprints": samples,
    }
    if is_short or not service.is_whole:
        report["truncated"] = True
    return report


def _names(units):
    """The server's names of the services to read, with the journal's."""
    names = {}
    for unit in units:
        name = journal_policy.unit_name(unit)
        if name:
            names[unit] = name
    if len(names) > journal_policy.MAX_FILTER_UNITS:
        most = journal_policy.MAX_FILTER_UNITS
        _say_once("many", f"{len(names)} services asked for, the first {most} are read")
        names = dict(list(names.items())[:most])
    return names


def collect_log_signals(
    units=None, signal_interval_s=None, enabled=True, _now=time.time, **kwargs
):
    """How many errors and warnings each of *units* logged in the last window,
    and the most frequent ones.

    It keeps nothing from one call to the next: the server tells what is new.
    """
    window = signal_interval_s
    if isinstance(window, bool) or not isinstance(window, (int, float)) or window <= 0:
        window = DEFAULT_WINDOW
    result = {"window_s": window, "units": {}}
    if not enabled:
        return result
    allowed, refused = journal_policy.filter_units(units or [])
    if refused:
        # Said, for a service that was not read is not one without an error.
        result["refused_units"] = sorted(str(u) for u in refused)
    names = _names(allowed)
    if not names:
        return result
    # The same window for both reads.
    until = _now()
    since = int(until) - int(window)
    services = {name: _Service() for name in names.values()}
    try:
        found, seconds = _count_lines(services, since, until)
    except Unread as e:
        _say_once("unread", f"{e}, no service is counted")
        return result
    if seconds is not None:
        result["truncated"] = True
        if seconds < 1:
            _say_once("unread", "less than a second was read in time")
            return result
        result["window_s"] = seconds
        until = since + seconds - 1e-6
    _said.discard("unread")
    try:
        _read_lines(found, since, until)
    except OutOfTime:
        pass
    except Unread as e:
        _say_once("lines", f"{e}, the counts have no samples")
    else:
        _said.discard("lines")
    some = [(unit, found[name]) for unit, name in names.items() if name in found]
    samples, short = _choose_samples(some)
    silent = {"error_rate": 0, "warn_rate": 0}
    for unit, name in names.items():
        if name in found:
            report = _report(found[name], samples[unit], unit in short)
        else:
            report = {**silent, "fingerprints": []}
        result["units"][unit] = report
    return result
