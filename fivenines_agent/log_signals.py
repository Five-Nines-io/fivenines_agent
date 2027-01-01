"""Counts the errors and warnings that the services logged in the last window,
with a masked sample of the most frequent ones: `data["logs"]`.

Two reads of the journal for all the services, on the collection loop:

    1. the warnings and errors of every service, without their text. It gives
       the counts, and tells which services have any: the others are silent.
    2. every line of those services alone. A trace can go on, and a private key
       begin, in lines that are neither: the counts of a service that is read
       to the end are those of its traces, not of their lines.

Each has READ_SECONDS, however many journalctl it takes: one more when a
service reaches its limit, for the others. Both are read as a stream: each line
is given to its service, masked with what that service wrote before and
counted, and only the errors that differ are held, HELD_MAX bytes of them at
most.

journalctl is not told where the window ends: it would stop at the first entry
dated after it, and a clock that was set back leaves some before the last ones.
Each entry's own time is compared with the window.

What was not read whole says `truncated`: on the block, the counts cover only
the first `window_s` seconds; on a service, its counts are whole and its
samples come from a part of its lines, or some were left out. A service that
was not read, one that the machine's own list refuses by then included, is not
in `units`; a silent one is, with two zeros.
"""

import json
import sys
import time
from collections import Counter
from contextlib import closing

from fivenines_agent import journal_policy
from fivenines_agent.debug import log
from fivenines_agent.journalctl import Journalctl, OutOfTime, Unread
from fivenines_agent.logs import (
    MAX_EXCERPT,
    SEVERITY_RANK,
    Assembler,
    CutLines,
    entry_message,
    fingerprint,
    json_entry,
    redact_excerpt,
    severity_from_priority,
)

DEFAULT_WINDOW = 60  # seconds, when the server sends none that can be used
READ_SECONDS = 3  # for each of the two
SAMPLE_SECONDS = 1  # to mask the samples, once all is read
SERVICE_LINES = 5000  # of one service, in the second read
SERVICE_HELD = 2_000_000  # bytes of its text, so that one leaves room to others
HELD_MAX = 32_000_000
TOP_FINGERPRINTS = 20  # of one service
SAMPLES_MAX_BYTES = 256 * 1024  # of all of them, as JSON

# What tells whose an entry is.
_OWNER = (
    "_SYSTEMD_UNIT,_SYSTEMD_SLICE,_PID,UNIT,_UID,OBJECT_SYSTEMD_UNIT,"
    "MESSAGE_ID,COREDUMP_UNIT"
)
_COUNTED = f"PRIORITY,{_OWNER}"
_READ = (
    "MESSAGE,SYSLOG_IDENTIFIER,CONTAINER_ID,_TRANSPORT,_STREAM_ID,_LINE_BREAK,"
    f"CONTAINER_PARTIAL_MESSAGE,{_COUNTED}"
)
_COREDUMP = "fc2e22bc6ee647b6b90729ab34a250b1"  # the MESSAGE_ID of a crash

_run = Journalctl().lines
_said: set = set()  # what the log was told and still holds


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
        self.is_whole = False  # whether the second one read all of them
        self.lacks_text = False  # whether one came without its text
        self.held = 0
        self._seen = {"error": 0, "warn": 0}  # by the second one, each alone
        self._read = 0
        self._kept = 0
        self._followed = CutLines()
        self._assembler = Assembler()
        self._is_in = False  # whether a line of its group is in the window
        self._fingerprints = {}
        self._groups = {}

    def end(self):
        """The second read is over. The journal can have changed since the
        first one: this service is whole when both gave the same lines."""
        self.is_whole = self._seen == self.lines

    def is_full(self):
        return self._read >= SERVICE_LINES or self.held >= SERVICE_HELD

    def read(self, entry, is_counted=True):
        """One that is not counted goes on with a key, a line or a trace, all the
        same."""
        self._read += 1
        severity = severity_from_priority(entry.get("PRIORITY"))
        message = entry_message(entry)
        if is_counted and severity in self._seen:
            self._seen[severity] += 1
            if entry.get("MESSAGE") is None:
                # journalctl gives no text of over 4,096 bytes.
                self.counts[severity] += 1
                self.lacks_text = True
        # Before the assembly: a key is written by one program, a line an entry.
        hidden = self._followed.hidden(entry, message)
        if not message:
            return
        line = {"priority": entry.get("PRIORITY"), "message": message}
        line["hidden"] = hidden
        ended = self._assembler.add(line)
        if ended is not None:
            self._end_group(ended)
        self._is_in = self._is_in or is_counted
        self.held = self._kept + sys.getsizeof(self._assembler.group["message"])

    def close(self):
        """Nothing goes on with its last line."""
        if self._assembler.group is not None:
            self._end_group(self._assembler.group)

    def _end_group(self, group):
        is_in, self._is_in = self._is_in, False
        if is_in:
            self._count(group)

    def _count(self, group):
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
    that crashed, which systemd-coredump says as root or as its own user."""
    fields = ["_SYSTEMD_UNIT", "_SYSTEMD_SLICE"]
    if entry.get("_PID") == "1":
        fields.append("UNIT")
    if entry.get("_UID") == "0":
        fields.append("OBJECT_SYSTEMD_UNIT")
    if _COREDUMP in _values(entry, "MESSAGE_ID"):
        by = entry.get("_SYSTEMD_UNIT")
        by_its_service = isinstance(by, str) and by.startswith("systemd-coredump@")
        if by_its_service or entry.get("_UID") == "0":
            fields.append("COREDUMP_UNIT")
    return {value for field in fields for value in _values(entry, field)}


def _values(entry, field):
    """A program can write one field several times."""
    value = entry.get(field)
    values = value if isinstance(value, list) else [value]
    return [value for value in values if isinstance(value, str)]


def _entries(args, units, fields, deadline):
    """The entries of *units*. Those that this machine does not let the agent
    read are taken out of it."""
    given = False
    # journalctl of before systemd 236 refuses the first way.
    for more in ([f"--output-fields={fields}"], []):
        for unit in [u for u in units if not journal_policy.unit_allowed(u)]:
            del units[unit]
        if not units:
            return
        asked = [word for unit in units for word in ("-u", unit)]
        try:
            with closing(_run([*more, *args, *asked], deadline)) as lines:
                for line in lines:
                    given = True
                    entry = json_entry(line)
                    if entry:
                        yield entry
            return
        except Unread:
            if given or not more:
                raise


def _time(entry):
    return int(entry["__REALTIME_TIMESTAMP"]) / 1_000_000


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

    args = [f"--since=@{since}", "-p", "4"]
    deadline = time.monotonic() + READ_SECONDS
    try:
        for entry in _entries(args, services, _COUNTED, deadline):
            if not since <= _time(entry) <= until:
                continue
            at = int(_time(entry)) - since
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
        with closing(_entries([start], left, _READ, deadline)) as entries:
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
                    service.read(entry, since <= _time(entry) <= until)
                    held += service.held - before
                if held > HELD_MAX:
                    return
        if not full:
            for service in left.values():
                service.end()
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
        if service.is_whole:
            # Else its last line can be the beginning of one, whose sample
            # would be masked without the rest: it has none.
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
    if is_short or service.lacks_text or not service.is_whole:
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
        if name not in services:
            continue  # refused since
        if name in found:
            report = _report(found[name], samples[unit], unit in short)
        else:
            report = {**silent, "fingerprints": []}
        result["units"][unit] = report
    return result
