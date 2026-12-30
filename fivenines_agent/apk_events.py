"""The change history of an Alpine host: `package_events`, read under the
server's top-level `apk_events` key.

apk 2.14 keeps no history, and apk 3's log leaves the packages out of a run
under `-q`. So the agent keeps the installed list it read, and each read is
compared with it: a package that came, left or changed version is an event.

- `after` null: `time` is exact, apk 3's /var/log/apk.log has that very line
  (same package, same versions), the last one of that package, under a run
  started after the read before and not after this one; `time` and
  `transaction` are that run's start. An older run may have been told already:
  its time and its key are never given twice.
- else the change happened between `after` (the read before) and `time` (the
  installed list's own time, its last change).

Not seen: a package that came and left between two reads. The first read
sends `[]` and starts from there.

The new list and the events it gave are written together, before anything is
sent (`<config_dir>/apk_events_state`), and an event leaves that file only
once the server answered `package_events: "stored"`: a lost answer sends the
same event again, under the same key, never a second one.

Nothing else of the log leaves the host: its command lines may hold an
address with a password.
"""

import hashlib
import json
import os
import re

from fivenines_agent import apt_state
from fivenines_agent.debug import log
from fivenines_agent.dnf_events import MAX_EVENTS, MAX_EVENTS_BYTES
from fivenines_agent.dnf_state import _iso
from fivenines_agent.state_file import replace_file

STATE_FILE = "apk_events_state"
STATE_VERSION = 1
STATE_MAX_BYTES = 32 * 1024 * 1024
# Events kept while the server does not take them: past it the oldest go.
MAX_WAITING = 20_000

LOG_FILE = "/var/log/apk.log"
# The end of apk's log that is read (nothing rotates it).
LOG_TAIL_BYTES = 4 * 1024 * 1024

_RUN = re.compile(r"Running `.*` at (\d{4}-\d\d-\d\d) (\d\d:\d\d:\d\d)")
_CHANGE = re.compile(
    r"\(\s*\d+/\d+\) (Upgrading|Downgrading|Installing|Purging) (\S+?)(?:@\S+)?"
    r" \((\S+)(?: -> (\S+))?\)"
)

# --- apk's version ordering ---------------------------------------------------

_PRE = ("alpha", "beta", "pre", "rc")
_POST = ("cvs", "svn", "git", "hg", "p")
# A part's kind, from the lowest to the highest.
_PRE_SUFFIX, _ENDED, _RELEASE, _COMMIT, _SUFFIX_NUMBER, _POST_SUFFIX = range(6)
_LETTER, _NUMBER = 6, 7
_PART = re.compile(
    r"\.?(?P<number>\d+)|_(?P<suffix>alpha|beta|pre|rc|cvs|svn|git|hg|p)(?![a-z])"
    r"(?P<count>\d*)|~(?P<commit>[0-9a-f]+)|-r?(?P<release>\d+)|(?P<letter>[a-z])",
    re.ASCII,
)


def version_key(version):
    """apk's own order (apk_version_compare, 3.0's answer), as a list that
    compares: 1.0_rc1 < 1.0 < 1.0-r0 < 1.0_p1 < 1.0a < 1.0.1. A later number
    that starts with a zero is compared as text."""
    _before, first, rest = re.split(r"(\d+|$)", version, maxsplit=1, flags=re.ASCII)
    key: list = [int(first or -1)]
    for part in _PART.finditer(rest):
        if number := part.group("number"):
            zero = number.startswith("0")
            key += [_NUMBER, 0, number] if zero else [_NUMBER, 1, int(number)]
        elif suffix := part.group("suffix"):
            if suffix in _PRE:
                key += [_PRE_SUFFIX, _PRE.index(suffix)]
            else:
                key += [_POST_SUFFIX, _POST.index(suffix)]
            if part.group("count"):
                key += [_SUFFIX_NUMBER, int(part.group("count"))]
        elif part.group("release"):
            key += [_RELEASE, int(part.group("release"))]
        elif part.group("commit"):
            key += [_COMMIT, part.group("commit")]
        else:
            key += [_LETTER, part.group("letter")]
    return key + [_ENDED]


def _action(before, after):
    if before is None:
        return "install"
    if after is None:
        return "remove"
    return "downgrade" if version_key(after) < version_key(before) else "upgrade"


# --- apk 3's log --------------------------------------------------------------


def _log_tail():
    """The end of apk's log, '' when there is none to read."""
    path = apt_state._path(LOG_FILE)
    st = apt_state._stat(path)
    if st is None or st.st_size == 0:
        return ""
    try:
        with open(path, "rb") as handle:
            handle.seek(max(0, st.st_size - LOG_TAIL_BYTES))
            return handle.read(LOG_TAIL_BYTES).decode("utf-8", "replace")
    except OSError:
        return ""


def logged_changes(since, until):
    """{(name, from, to): start of the run} of apk's log, for the runs started
    after since and not after until (epochs, whole seconds). Of a package only
    its last logged change counts, whatever its date: an earlier one was undone
    or followed, so it dates nothing that is there now."""
    last = {}
    started = None
    for line in _log_tail().split("\n"):
        if run := _RUN.fullmatch(line):
            started = _started(f"{run.group(1)}T{run.group(2)}Z")
        elif change := _CHANGE.fullmatch(line):
            word, name, first, second = change.groups()
            before, after = first, second
            if word == "Installing":
                before, after = None, first
            last[name] = (before, after, started)
    return {
        (name, before, after): start
        for name, (before, after, start) in last.items()
        if start is not None and since < start <= until
    }


def _started(text):
    try:
        return int(apt_state._epoch(text))
    except ValueError:
        return None


# --- Events -------------------------------------------------------------------


def _event(change, arch, time_, after):
    name, before, version = change
    action = _action(before, version)
    parts = [str(p) for p in (time_, action, name, arch, before, version)]
    key = hashlib.sha256("\0".join(["apk", *parts]).encode("utf-8", "replace"))
    return {
        "key": key.hexdigest(),
        "time": _iso(time_),
        "after": _iso(after),
        "transaction": _iso(time_),
        "action": action,
        "name": apt_state._scrub(name),
        "arch": apt_state._scrub(arch, apt_state.NAME_MAX),
        "from": apt_state._scrub(before),
        "to": apt_state._scrub(version),
    }


def changes_between(kept, packages, read_at, changed_at):
    """The events that lead from the kept list to packages, oldest first."""
    old = kept["packages"]
    changes = {}
    for name in old.keys() | packages.keys():
        before, after = old.get(name), packages.get(name)
        versions = (name, before and before[0], after and after[0])
        if versions[1] != versions[2]:
            changes[versions] = (after or before)[1]
    if not changes:
        return []
    logged = logged_changes(kept["read_at"], read_at)
    # The list's own time, unless a clock that was set, or a list put back
    # from elsewhere, dates it out of the interval: then this read's.
    after = min(kept["read_at"], read_at)
    time_ = changed_at if after <= changed_at <= read_at else read_at
    events = []
    for change, arch in changes.items():
        if change in logged:
            events.append(_event(change, arch, logged[change], None))
        else:
            events.append(_event(change, arch, time_, after))
    return sorted(events, key=lambda e: (e["time"], e["name"]))


def _fitting(events):
    """How many of the oldest events one message takes."""
    size = 2
    for count, event in enumerate(events[:MAX_EVENTS]):
        size += len(json.dumps(event)) + 2
        if size > MAX_EVENTS_BYTES:
            return count
    return min(len(events), MAX_EVENTS)


# --- The file -----------------------------------------------------------------


def _valid_package(kept):
    """[version, architecture], the second null when apk's list has none."""
    return (
        isinstance(kept, list)
        and len(kept) == 2
        and isinstance(kept[0], str)
        and (kept[1] is None or isinstance(kept[1], str))
    )


def _valid(kept):
    return (
        isinstance(kept, dict)
        and kept.get("version") == STATE_VERSION
        and isinstance(kept.get("read_at"), int)
        and isinstance(kept.get("packages"), dict)
        and all(map(_valid_package, kept["packages"].values()))
        and isinstance(kept.get("events"), list)
        and all(
            isinstance(e, dict) and isinstance(e.get("key"), str)
            for e in kept["events"]
        )
    )


class ApkEvents:
    """The worker's event reader, as dnf_events._EventLog: read(), then
    commit() once the server stored what it returned. newest: the dry run,
    which shows what the next read would send and writes nothing."""

    def __init__(self, path, newest=False):
        self.path = path
        self.newest = newest
        # The last committed read was cut: more follows (the drain).
        self.more = False
        self._sent: list = []
        self._cut = False

    def _load(self):
        """What the last read kept; None when there is none, or it is not what
        this agent writes (the history starts again)."""
        data = apt_state._read_file(self.path, STATE_MAX_BYTES)
        if data is None:
            # There and unreadable: replacing it would lose what waits.
            if os.path.lexists(self.path):
                raise OSError("the kept list cannot be read")
            return None
        try:
            kept = json.loads(data)
        except ValueError:
            kept = None
        if not _valid(kept):
            log("apk_events: the kept list is not readable, starting again", "error")
            return None
        return kept

    def _save(self, kept):
        replace_file(
            self.path,
            json.dumps(kept, separators=(",", ":")).encode("ascii"),
            temp_name=os.path.basename(self.path) + ".tmp",
        )

    def read(self, packages, read_at, changed_at):
        """(events, truncated) of the installed list read at read_at and last
        changed at changed_at; events None when the agent cannot keep its own
        file (an event not kept could be sent twice, or lost), or when anything
        else fails: the rest of the message goes, the file stays as it was."""
        self._sent, self._cut = [], False
        try:
            kept = self._load()
            waiting = []
            if kept is not None:
                fresh = changes_between(kept, packages, read_at, changed_at)
                waiting = kept["events"] + fresh
            if len(waiting) > MAX_WAITING:
                log("apk_events: too many events wait, the oldest are lost", "error")
                waiting = waiting[-MAX_WAITING:]
            if not self.newest:
                self._save(
                    {
                        "version": STATE_VERSION,
                        "read_at": read_at,
                        "packages": packages,
                        "events": waiting,
                    }
                )
        except Exception as e:
            log(f"apk_events: the list cannot be kept: {type(e).__name__}", "error")
            return None, False
        count = _fitting(waiting)
        sent = waiting[:count]
        self._sent, self._cut = [e["key"] for e in sent], count < len(waiting)
        return sent, self._cut

    def commit(self):
        """The server stored what read() returned: those events leave the file."""
        self.more = self._cut
        sent, self._sent = set(self._sent), []
        if not sent:
            return
        try:
            kept = self._load()
            if kept is not None:
                left = [e for e in kept["events"] if e["key"] not in sent]
                self._save({**kept, "events": left})
        except Exception as e:
            # Sent again under the same keys: the server drops them.
            log(f"apk_events: the list cannot be kept: {type(e).__name__}", "error")
