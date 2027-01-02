"""Follows the journal of the services that the server asks for, and sends each
of their lines, masked (contract: tests/fixtures/log_lines_contract.json).

The TOP-LEVEL config key `log_lines` turns it on; `false` turns it off, and an
absent key changes nothing. The services are cut by journal_units.allow, asked
again before each reading and each send.

One daemon thread, which the collection loop never waits for: configure() reads
the settings of a new config, report() takes what the thread found, and neither
looks at a file or at the journal. It takes SHARE of a processor on average:
asked with each entry, it sleeps off what it took.

The journal is the buffer. Here there is one batch in memory and, on the disk,
one small file: the place up to which the server has everything
(`log_lines_cursor`, owner-only), and the holes before it that the server does
not know yet. It moves on when the server says that it stored a batch, or over
what holds no line of these services. An agent that stops writes nothing: the
next one goes on from there. What the journal had and is not sent is said, as a
hole: from when, to when and why. A place that is lost is a hole too, and so is
all that cannot be told. Two things are left out without one: what waits when
the services are switched off or refused here, and what comes over the server's
amount for a day.

The journal is read one boot at a time. The machine's clock can be set, so it
decides nothing here: how late a line is and whether it is of before its service
was asked for are told by the clock of its boot, and between two boots by the
order in which this agent, and the ones before it, saw them. A reading leaves
what was written since a second before it began: journalctl looks at one file of
the journal after another, and journald writes in all of them meanwhile.

Neither a line nor any part of one is ever written on the disk or in the
agent's own log.
"""

import gzip
import hashlib
import json
import math
import os
import random
import re
import time
import uuid
from collections import deque
from itertools import chain, islice, takewhile, zip_longest
from threading import Event, Lock, Thread
from typing import NamedTuple, Optional

from fivenines_agent import journal_policy
from fivenines_agent.debug import log
from fivenines_agent.env import log_lines_domain
from fivenines_agent.log_lines_door import PATH, Door
from fivenines_agent.log_lines_journal import (
    LOST,
    Journal,
    JournalError,
    Moment,
    Place,
    TooLong,
    span,
)
from fivenines_agent.log_lines_mask import Following, ident, shortened
from fivenines_agent.logs import REDACTION_VERSION
from fivenines_agent.remote_shell import ANOTHER, Refused, read_host
from fivenines_agent.scrub import log_safe
from fivenines_agent.server_address import ServerAddress
from fivenines_agent.signal_flag import SignalFlag
from fivenines_agent.state_file import replace_file

CURSOR_FILE = "log_lines_cursor"
# The name the uninstallers remove.
CURSOR_TEMP = "log_lines_cursor.tmp"
# Over what the largest one weighs: the longest names, holes and boots.
CURSOR_MAX_BYTES = 524_288
_CURSOR_RE = re.compile(r"[A-Za-z0-9=;_-]{1,512}")
LOAD_TRIES = 3  # of a file that is there and cannot be read
_BOOT_RE = re.compile(r"[0-9a-f]{0,32}")
BOOTS_MAX = 2000  # kept of those that are over
BOOTS_NEW = 100  # of those that nobody saw, whose dates are asked for
WHYS = ("rotated", "behind", "rate", "refused")
HOLES_MAX = 1000  # past it the last two are made one
HOLES_SENT = 50  # with one batch

SENT_MAX_BYTES = 2_000_000
INFLATED_MAX_BYTES = 6_000_000
GZIP_LEVEL = 6

RETRY_FIRST, RETRY_MOST, RETRY_RANDOM = 5, 300, 0.2
RATE_WAIT, DAY_WAIT, DAY_WAIT_MOST = 60, 3600, 86400
WAIT_MOST = 300
AFTER_TOO_LARGE = 1  # seconds before the next one, after a 413
LATE_MAX = 900  # because of the rate; past it, on to the present
# How long the server's last wait_s counts, when there is nothing to send.
PACE_KEPT = 300

SHARE = 0.25  # of a processor, for the thread
SHARE_SAVED = 0.1  # seconds of it kept for a burst
LONGEST_SLEEP = 1
SETTLED = 1_000_000  # microseconds: what is younger waits for the next reading

BUILD_MAX = 10  # seconds spent reading one batch
SCAN_MAX = 20_000  # entries read for one batch
ENTRIES_BEFORE = 200  # read before a place, for the masking alone
CUT_LINES = (  # the marks of an entry whose line the next one goes on with
    ("_LINE_BREAK=line-max", "_LINE_BREAK=pid-change"),
    ("CONTAINER_PARTIAL_MESSAGE=true",),
)
MOVE_EVERY = 60  # seconds between two moves over what is not ours
SAVE_EVERY = 300  # seconds between two writes of the place, nothing sent
REST = 60  # seconds after a journal that cannot be read, or an error of ours
# Whatever happens: a step that neither sent nor read anything new is followed
# by so many seconds of rest, and so is each one after BARREN_MAX in a row
# without a batch taken.
FLOOR = 1
BARREN_MAX = 100
OUR_NAMES = rf"api|logs{ANOTHER}"  # .fivenines.io, where the lines may go
URL_SHOWN = 120  # characters of a refused address in the log
VETO_LOOK = 15  # seconds between two looks at journal_units.allow, waits included

CEILINGS = {
    "wait_s": (15, WAIT_MOST),
    "batch_lines": (5000, 10_000),
    "batch_bytes": (1_000_000, 4_000_000),
    "line_bytes": (16_384, 65_536),
    "minute_lines": (20_000, None),
    "minute_bytes": (4_000_000, None),
    "catch_up_s": (21_600, 86_400),
}


class Settings(NamedTuple):
    units: tuple
    wait_s: int
    batch_lines: int
    batch_bytes: int
    line_bytes: int
    minute_lines: int
    minute_bytes: int
    catch_up_s: int
    # Where the lines go. None: nowhere, the server gave none that is good.
    address: Optional[ServerAddress] = None
    # Another number each time the switch is turned on. None: not said.
    turned_on: Optional[int] = None
    said_at: Optional[Moment] = None  # the first answer with that number
    # The Moment at which each service came, by the journal's name for it.
    came: Optional[dict] = None


class Line(NamedTuple):
    wire: dict
    size: int  # bytes of its text, the one count of the contract
    born: float
    place: Place


class Batch:
    """What one request holds, and what it lets the place move to."""

    def __init__(self, lines, holes, place, more):
        self.lines = lines
        self.holes = holes
        self.place = place
        # The journal held more when it was read.
        self.more = more


def read_settings(value):
    """The Settings of a `log_lines` key, None when it cannot be read. A number
    that is none, or absent, is the contract's own example; no number goes over
    the agent's ceilings."""
    if not isinstance(value, dict) or not isinstance(value.get("units"), list):
        return None
    numbers = {}
    for name, (usual, most) in CEILINGS.items():
        number = value.get(name)
        if type(number) is not int or number < 1:
            number = usual
        numbers[name] = number if most is None else min(number, most)
    # At most what the allowlist itself reads of a server's list.
    units = value["units"][: journal_policy.MAX_FILTER_UNITS]
    units = tuple(
        unit
        for unit in units
        if isinstance(unit, str) and len(unit) <= journal_policy.UNIT_NAME_MAX
    )
    turned_on = value.get("turned_on")
    turned_on = turned_on if type(turned_on) is int else None
    return Settings(units=units, turned_on=turned_on, **numbers)


def read_address(value, domain):
    """The ServerAddress of a `url`: https, one of the names that *domain*
    allows and the path of the lines. Raises Refused for any other."""
    host, port = read_host(value, "url", "https://", PATH, OUR_NAMES, domain)
    return ServerAddress(host, port, True)


def allowed_units(units):
    """(the services that may be read, by the name the journal has for them;
    those that this machine refuses, as the server wrote them)."""
    allowed, refused = [], []
    for unit in dict.fromkeys(units):
        name = journal_policy.unit_name(unit)
        if name and journal_policy.unit_allowed(unit):
            allowed.append(name)
        else:
            refused.append(unit)
    return allowed, refused


def _digest(token):
    """Tells whether a place was kept under this token, and no more."""
    return hashlib.sha256(f"fivenines:log-lines:{token}".encode()).hexdigest()[:32]


class Share:
    """The part of a processor the thread may take, on average. Past it the
    thread sleeps, and what the journal still has to say waits in journalctl."""

    def __init__(self):
        self.left = SHARE_SAVED
        self.used = time.thread_time()
        self.seen = time.monotonic()

    def keep(self):
        used, now = time.thread_time(), time.monotonic()
        gained = (now - self.seen) * SHARE
        self.left = min(SHARE_SAVED, self.left + gained) - (used - self.used)
        self.used, self.seen = used, now
        if self.left < 0:
            time.sleep(min(-self.left / SHARE, LONGEST_SLEEP))


class LogLines(Thread):
    def __init__(self, connect, token, path, stopping, journal=None, door=None):
        """*connect* gives a connection to an address, *token* its key as it is
        now, *path* is the file of the place, *stopping* says that the agent
        was asked to stop."""
        super().__init__(name="log-lines", daemon=True)
        self._stop_event = Event()
        self._agent_stops = stopping
        self._journal = journal or Journal(self.stopped)
        self._door = door or Door(connect)
        self._token = token
        self._path = path
        # It waits a duration, whatever is done to the clock meanwhile.
        self._wake = SignalFlag()

        # What the collection loop says, under the lock.
        self._lock = Lock()
        self._answers = 0  # of /collect, each one a config
        self._domain = log_lines_domain()
        self._refusal = None  # what was last wrong with it
        self._closed = False  # the door said "off"; until a config asks again
        self._asked = None  # Settings while it is on
        self._offs = 0
        self._can_read = None  # None: not said yet
        self._paused = False
        self._host_off = False  # said by the last answer

        # What report() reads, each replaced whole by the thread.
        self._state = "ok"
        self._vetoed = []
        self._oldest = None  # when the first line that waits was written

        # The thread's own.
        self._offs_done = 0
        self._not_before = 0.0
        self._refused_at = None  # self._answers when the server refused us
        self._too_old = False
        self._on_from_start = None  # whether the first config had it on
        self._loaded = False
        self._load_failures = 0
        self._left_over = False  # a file to delete that is still there
        self._kept = None  # the place on the disk
        self._owed = []  # the holes before it, on the disk too
        self._times = []  # from when to when what comes after it may be dated
        self._set_at = None  # the Moment at which the clock was last seen set
        self._policy = False  # what journal_units.allow said at the last look
        self._active = False  # this step sent, or read something new
        self._barren = 0  # steps in a row without a batch taken
        self._saved = None  # the Moment of the last write
        self._saved_under = None
        self._pace = None  # (the server's last wait_s, when)
        self._sent = deque()  # (when, lines, bytes) of the last minute
        self._said = {}
        self._share = Share()
        self._start_afresh()
        # After a start, as late as the agent was away.
        self._base = None

    # --- The collection loop's side ---------------------------------------

    def configure(self, config):
        """An answer of /collect, each one in its order, as soon as it is read,
        under the synchronizer's lock. Returns what is to be logged."""
        with self._lock:
            self._answers += 1
            # update() may still hold the answer of before.
            self._host_off = not config.get("enabled", True)
            # Until update() says that it is on.
            self._paused = self._paused or self._host_off
            refusal = self._ask(config.get("log_lines"))
            if self._on_from_start is None:
                self._on_from_start = self._asked is not None
            said, self._refusal = self._refusal, refusal or self._refusal
        self._wake.set()
        return None if refusal == said else refusal

    def update(self, can_read, paused=False):
        """At each pass of the loop: whether the journal can be read. *paused*:
        the server switched the whole host off, so nothing is read nor sent,
        and the place stays."""
        with self._lock:
            now = bool(can_read), paused or self._host_off
            changed = now != (self._can_read, self._paused)
            self._can_read, self._paused = now
        if changed:
            self._wake.set()

    def _ask(self, value):
        """Returns what is wrong with *value*, None when nothing is."""
        if value is None:
            return None
        if value is False:
            self._turn_off()
            return None
        settings = read_settings(value)
        if settings is None:
            return "log_lines: the server's settings cannot be read"
        if self._closed:  # on again, from now
            self._closed, self._asked = False, None
        said_at = now = self._journal.now()
        if self._asked is not None:
            number = self._asked.turned_on
            if settings.turned_on in (None, number):
                settings = settings._replace(turned_on=number)
                said_at = self._asked.said_at
            elif number is not None:
                self._turn_off()
            # Else the place alone tells whether that number is another one.
        before = self._asked.came if self._asked else {}
        names = filter(None, map(journal_policy.unit_name, settings.units))
        address, refusal = self._address(value.get("url"))
        self._asked = settings._replace(
            address=address,
            said_at=said_at,
            came={name: before.get(name, now) for name in names},
        )
        if refusal is None:
            self._refusal = None
        return refusal

    def _turn_off(self):
        self._asked = None
        self._offs += 1

    def _address(self, url):
        """(that of *url*, None), or (None, what is wrong with it)."""
        try:
            return read_address(url, self._domain), None
        except Refused as e:
            seen = url if isinstance(url, str) else type(url).__name__
            why = f"{e}: {log_safe(seen, URL_SHOWN)}"
            why = "the server gives none" if url is None else why
            return None, f"log_lines: no address to send to, {why}"

    def is_on(self):
        with self._lock:
            return self._asked is not None and not self._paused

    def report(self):
        """What /collect says of it, None while it is off. What the thread
        found, and nothing looked at here."""
        with self._lock:
            asked = None if self._paused else self._asked
        if asked is None:
            return None
        oldest = self._oldest
        behind = 0 if oldest is None else max(0, int(time.monotonic() - oldest))
        return {
            "state": self._state,
            "behind_s": behind,
            "vetoed": [unit for unit in self._vetoed if unit in asked.units],
        }

    def stop(self):
        self._stop_event.set()
        self._wake.set()

    def stopped(self):
        return self._stop_event.is_set() or self._agent_stops()

    # --- The thread --------------------------------------------------------

    def run(self):
        self._share = Share()  # this thread's own clock
        while not self.stopped():
            self._wake.clear()
            wait = self._guarded_step()
            if wait is None or wait > 0:
                self._wake.wait(wait)

    def _guarded_step(self):
        self._share.keep()
        self._active = False
        wait = self._tried_step()
        if self.stopped():
            return 0
        if wait is not None and wait < FLOOR:
            self._barren += 1
            if not self._active or self._barren > BARREN_MAX:
                wait = self._hold(FLOOR)
        else:
            self._barren = 0
        if self._asked is None:
            return wait
        return VETO_LOOK if wait is None else min(wait, VETO_LOOK)

    def _tried_step(self):
        try:
            return self._step()
        except JournalError as e:
            if self.stopped():
                return 0
            self._say("journal", f"log_lines: {e}")
            self._be("no_access")
        except Exception as e:
            # Its type alone: its text can quote a line.
            self._say("error", f"log_lines: {type(e).__name__}")
            self._go_back()
        self._leave()
        return self._hold(max(REST, self._not_before - time.monotonic()))

    def _step(self):
        """One thing done. The seconds to wait before the next one, None to
        wait for the collection loop to say something."""
        # What a service that comes later writes is after it, so nothing is
        # read, nor left behind, from then on.
        self._until = self._journal.now()
        with self._lock:
            asked, offs, answers = self._asked, self._offs, self._answers
            can_read, paused, closed = self._can_read, self._paused, self._closed
        if can_read is None:
            return None
        if offs != self._offs_done:
            if not self._forget():
                return REST
            self._offs_done = offs
        if asked is None:
            return None
        if not self._journal.now().boot:
            raise JournalError("this boot has no name")
        if closed:
            return REST if self._left_over and not self._forget() else None
        # First of all, whatever it waits for: a service that is refused leaves
        # nothing, and one that comes counts from its arrival.
        units = self._look(asked)
        if self._kept and asked.turned_on not in (None, self._turned_on):
            came = self._came
            self._forget()
            self._came = came
            self._start_over(asked)
        if units and self._kept is not None:
            self._follow(units)
        elif not units and (self._kept or not self._loaded or self._left_over):
            waits = self._not_before, self._refused_at
            self._forget()
            self._not_before, self._refused_at = waits
        if self._too_old:
            return None
        if paused:
            self._leave()
            return None
        if units and can_read and self._kept is None:
            # From now, whatever it waits for.
            self._find_place(asked)
            self._follow(units)
        if asked.address is None:
            # The place stays, and what is after it.
            self._be("refused")
            self._leave()
            return None
        if self._refused_at is not None:
            if answers == self._refused_at:
                return None
            self._refused_at, self._not_before = None, 0.0
        left = self._not_before - time.monotonic()
        if left > 0:
            return left
        if not can_read:
            self._be("no_access")
            self._leave()
            return None
        if not units:
            self._be("ok")
            return self._hold(asked.wait_s)
        self._find_place(asked)
        self._follow(units)
        if self._todo:
            return self._send(asked, units, answers)
        wait, asked = self._room(asked)
        if wait > 0:
            return self._hold(wait)
        self._read(asked, units)
        if self._todo or self._more:
            return 0
        self._be("ok")
        return self._hold(self._pace_now(asked))

    def _look(self, asked):
        """The services that may be read now. Keeps when each one came: with
        the config that names it, or, when journal_units.allow refused it or
        changed since the last look, now."""
        units, refused = allowed_units(asked.units)
        policy, now = journal_policy.patterns(), self._journal.now()
        # At the first look, nothing says that it changed.
        same = self._policy in (False, policy)
        vetoed = {journal_policy.unit_name(unit) for unit in self._vetoed}
        for name in units:
            since = asked.came[name]
            if name not in self._came:
                self._came[name] = since if same and name not in vetoed else now
            elif same and since.up > self._came[name].up:
                self._come_again(name, since)
        self._came = {name: self._came[name] for name in units}
        self._policy, self._vetoed = policy, refused
        return units

    def _come_again(self, name, since):
        """A service that the server took back and named again since the last
        look: nothing of before leaves."""
        self._came[name] = since
        if name in self._units:
            for batch in self._todo:
                self._cut(batch, self._units.keys() - {name})
            self._units[name], self._saved_under = since, None
            self._unread.add(name)

    def _hold(self, seconds):
        self._not_before = time.monotonic() + seconds
        return seconds

    def _pace_now(self, asked):
        """How long to wait when nothing is left: what the server last said,
        for as long as that counts."""
        if self._pace is not None:
            wait, when = self._pace
            if time.monotonic() - when < PACE_KEPT:
                return wait
        return asked.wait_s

    def _be(self, state):
        if state != self._state:
            log(f"log_lines: {self._state} -> {state}", "info")
            self._state = state
            if state == "ok":
                self._said.clear()

    def _say(self, what, line):
        """At error level once, until it changes or all goes well again."""
        level = "debug" if self._said.get(what) == line else "error"
        self._said[what] = line
        log(line, level)

    # --- The place ---------------------------------------------------------

    def _start_afresh(self):
        self._stream, self._seq = str(uuid.uuid4()), 1
        self._units = {}  # each service, and its arrival
        self._came = {}  # when each service that may be read came
        self._boots = []  # those known, the oldest first
        self._ranks = {}
        self._learned = False  # which boots there are, this one included
        self._is_loaded = False  # these services were read from the disk
        self._unsure = None  # since when nobody knows, the place being lost
        self._place = None  # up to where the journal was read
        self._following = Following()  # what is under way at that place
        self._unread = set()  # but for these, of which nothing was read
        self._told = set()  # what is gone before these files, or places, is told
        self._todo = deque()  # one batch, or the parts of one too large
        self._holes = []  # [from, to, why], not in a batch yet
        self._holes_wait = False  # until a batch is taken
        self._stored_since = True  # a line, since the last hole was added
        self._more = False
        self._failures = 0
        self._moved_at = -math.inf
        self._from_present = False
        self._turned_on = None  # under which switch the place is
        self._left_at = None  # since when it is not the rate that keeps us
        self._base = 0.0  # seconds late that are not the rate's doing
        self._oldest = None

    def _forget(self):
        """Off, or no service left: nothing stays, on the disk either. False
        when the file is still there."""
        self._start_afresh()
        self._kept, self._owed, self._loaded = None, [], True
        self._times, self._set_at = [], None
        self._not_before, self._refused_at = 0.0, None
        try:
            os.unlink(self._path)
        except FileNotFoundError:
            pass
        except OSError as e:
            self._say("file", f"log_lines: {CURSOR_FILE}: {type(e).__name__}")
            self._left_over = True
            return False
        self._left_over = False
        return True

    def _start_over(self, asked):
        """The place is of another switch: from the answer that says so."""
        self._came = {
            name: max(came, asked.said_at, key=lambda moment: moment.up)
            for name, came in self._came.items()
        }

    def _go_back(self):
        """To the place that the server has everything up to. The holes after
        it are found again."""
        self._leave_batch()
        self._holes = [list(hole) for hole in self._owed]
        # How late that place is says nothing of the rate.
        self._move_to(self._kept)
        self._base, self._more = None, False
        self._told.clear()

    def _move_to(self, place):
        """Not by reading on: what is under way there is not known yet."""
        self._place, self._following = place, Following()
        self._unread = set(self._units)

    def _leave_batch(self):
        """What it held is not sent as it was. Its number is not used again:
        the server may have taken it, its answer lost."""
        self._todo.clear()
        self._seq += 1
        self._oldest = None

    def _leave(self):
        """What makes us late from now on is not the rate."""
        if self._left_at is None:
            self._left_at = time.monotonic()

    def _find_place(self, asked):
        if not self._loaded:
            if not self._load(asked):
                self._unsure = self._unknown(asked)
            self._loaded = True
        if not self._learned:
            self._learn_boots()
        if self._kept is None:
            # Turned on: from when its services came.
            self._turned_on = asked.turned_on
            since = min(self._came.values(), key=lambda came: came.up)
            unsure = self._unsure
            if not self._to(since):
                self._to_present()
                unsure = [*(unsure or ()), since]
            if unsure:
                now = self._journal.now()
                self._add_hole(span(*unsure, now, self._place.moment()), "behind")
            self._unsure = None
            self._settle(self._place)
        elif self._from_present:
            self._to_present()
            self._settle(self._place)
            self._from_present = False
            self._save()
        elif self._place is None:
            self._move_to(self._kept)
        self._from_present = False

    def _unknown(self, asked):
        """Since when nobody knows what was sent, the place being lost: as far
        back as a line can still leave, and further when the file, there and of
        no use, was written before that."""
        now = self._journal.now()
        since = now.t - asked.catch_up_s * 1_000_000
        try:
            since = min(since, os.stat(self._path).st_mtime_ns // 1000)
        except OSError:
            pass
        return [Moment(since, "", None), now]

    # Which boot came after which: the machine's clock cannot tell.

    def _set_boots(self, boots):
        self._boots = boots
        self._ranks = {boot: n for n, boot in enumerate(boots)}

    def _learn_boots(self):
        """This boot is the last one. One that no agent knew when it began came
        after all that they knew, if its entries are dated so. Else it may be of
        before, its journal not seen for a time: it is not read, and a hole."""
        now = self._journal.now()
        found = [boot for boot in self._journal.boots() if boot != now.boot]
        found = [boot for boot in found if boot not in self._ranks]
        known = list(self._boots)
        moments = [] if self._kept is None else [self._kept.moment()]
        moments += self._units.values()
        came_after, holes = [], []
        if any(moment.boot != now.boot for moment in moments):
            for boot in found[:BOOTS_NEW]:
                try:
                    first = self._journal.first_from(None, boot)
                    last = self._journal.last_of(boot)
                except TooLong:  # nobody can say when it was
                    holes.append(self._dates(self._kept, now))
                    continue
                if None in (first, last):  # deleted meanwhile
                    continue
                if now.boot in known or first.t <= max(self._times):
                    holes.append((min(first.t, last.t), max(first.t, last.t)))
                else:
                    came_after.append((first.t, boot))
            if len(found) > BOOTS_NEW:
                holes.append(self._dates(self._kept, now))
        after = [boot for _, boot in sorted(came_after)]
        before = [boot for boot in found if boot not in after]
        here = [now.boot] if now.boot not in known else []
        self._set_boots([*before, *known, *after, *here])
        for times in holes:
            self._holes.append([*times, "behind"])
            self._owed.append([*times, "behind"])
        self._learned = True

    def _follow(self, units):
        if self._units.keys() != set(units):
            # A service that comes later is read from its arrival on, however
            # late the others are.
            new = set(units) - self._units.keys()
            if new and self._is_loaded:
                # It may have come before this agent started.
                times = self._dates(self._kept, self._journal.now())
                self._add_hole(times, "behind")
                self._owed.append([*times, "behind"])
            self._units = {
                unit: self._units.get(unit, self._came[unit]) for unit in units
            }
            self._unread |= new
            for batch in self._todo:
                self._cut(batch, units)
            self._save()
        elif self._is_time_to_save() or self._saved_under != _digest(self._token()):
            self._save()
            self._learned = False  # a directory may have come meanwhile
        self._is_loaded = False

    def _is_time_to_save(self):
        """So that the file never says too little of the times since then: now
        and then, and when somebody set the clock."""
        now, saved = self._journal.now(), self._saved
        if saved is None or saved.boot != now.boot:
            return True
        if abs(now.set - saved.set) > 1_000_000:
            self._set_at = now
            return True
        return now.up - saved.up >= SAVE_EVERY * 1_000_000

    def _dates(self, place, *others):
        """From when to when what came between *place* and *others* may be
        dated."""
        times = span(place.moment(), *others)
        if self._was_set_since(place):
            times = *times, *self._times
        return min(times), max(times)

    def _was_set_since(self, place):
        _, boot, up = place.moment()
        at = self._set_at
        if at is None:
            return False
        if boot == at.boot:
            return up is None or up <= at.up
        return self._ranks.get(boot, -1) < self._ranks.get(at.boot, -1)

    @staticmethod
    def _cut(batch, units):
        """What the machine or the server took back since it was read."""
        batch.lines = [line for line in batch.lines if line.wire["u"] in units]

    def _to_present(self):
        """To the end of the journal, as it was when this step began."""
        if not self._to(self._until):
            raise JournalError("the end of the journal is not found")

    def _to(self, since):
        """To the last entry of before *since*, or to the start of this boot.
        False when it is too far back."""
        entry, sure = self._last(since)
        if sure:
            place = Place(None, *since) if entry is None else entry.place()
            self._move_to(place)
        return sure

    def _last(self, until):
        """(the last entry of this boot that was settled at *until*, None when
        there is none; whether that is sure, for it can be too far back)."""
        started, seen = time.monotonic(), 0
        entries = self._journal.back()
        try:
            for entry in entries:
                self._share.keep()
                if entry is not LOST and self._is_settled(entry, until):
                    return entry, True
                seen += 1
                if seen >= SCAN_MAX or time.monotonic() - started > BUILD_MAX:
                    return None, False
        finally:
            entries.close()
        return None, True

    @staticmethod
    def _is_settled(entry, until):
        """Whether all that was written before *entry* is where a reading that
        begins at *until* sees it."""
        if entry.boot != until.boot or entry.up is None:
            return True
        return entry.up <= until.up - SETTLED

    def _load(self, asked):
        """Take up the place kept, but for that of another switch. False when
        there should be one and it is lost; without a file there is none to
        lose when this agent saw it off before."""
        try:
            with open(self._path, "rb") as file:
                data = file.read(CURSOR_MAX_BYTES)
        except FileNotFoundError:
            return not self._on_from_start
        except OSError as e:
            self._load_failures += 1
            if self._load_failures < LOAD_TRIES:
                raise
            self._say("file", f"log_lines: {CURSOR_FILE}: {type(e).__name__}")
            return False
        try:
            kept = json.loads(data)
            cursor, t = kept["cursor"], kept["t"]
            units = {unit: Moment(*since) for unit, since in kept["units"].items()}
            saved = Moment(*kept["saved"])
            set_at = kept["set_at"] and Moment(*kept["set_at"])
            holes = [[start, end, why] for start, end, why in kept["holes"]]
            times = [t, *(time for hole in holes for time in hole[:2])]
            moments = [*units.values(), saved, *filter(None, [set_at])]
            times += [moment.t for moment in moments] + kept["times"]
            good = (
                (cursor is None or _CURSOR_RE.fullmatch(cursor))
                and all(type(time) is int and time > 0 for time in times)
                and all(hole[2] in WHYS for hole in holes)
                and all(type(moment.up) is int for moment in moments)
            )
            wait, boot, up = kept["holes_wait"] is True, kept["boot"], kept["up"]
            since, until = kept["times"]
            good = good and (up is None or type(up) is int)
            boots, turned_on = list(kept["boots"]), kept["turned_on"]
            known = [boot, *boots, *(moment.boot for moment in moments)]
            good = good and all(_BOOT_RE.fullmatch(one) for one in known)
            good = good and (turned_on is None or type(turned_on) is int)
            # Under another token it is another host's: what that one agreed to
            # says nothing of this one.
            good = good and kept["key"] == _digest(self._token())
        except (ValueError, TypeError, KeyError, AttributeError, RecursionError) as e:
            self._say("file", f"log_lines: {CURSOR_FILE}: {type(e).__name__}")
            return False
        if good and asked.turned_on not in (None, turned_on):
            self._start_over(asked)
        elif good:
            # One taken back and named again since this agent started, or
            # refused here and allowed again, counts from then.
            self._units = {
                unit: self._came[unit] if self._came_late(unit, asked) else since
                for unit, since in units.items()
            }
            self._kept = Place(cursor, t, boot, up)
            self._from_present = kept.get("from_present") is True
            self._set_boots(boots)
            self._holes, self._holes_wait = holes, wait
            self._owed = [list(hole) for hole in holes]
            self._times, self._set_at = [since, until], set_at
            self._saved, self._turned_on = saved, turned_on
            self._is_loaded = True
        return bool(good)

    def _came_late(self, unit, asked):
        came = self._came.get(unit)
        return came is not None and came.up > asked.said_at.up

    def _settle(self, place):
        """The server has all that is before *place*, or it is in a hole."""
        waiting = [hole for batch in self._todo for hole in batch.holes]
        self._owed = [list(hole) for hole in waiting + self._holes]
        self._kept = place
        here, boot = self._journal.now().boot, place.boot
        if boot == here and not self._was_set_since(place):
            self._times = []
        over = self._ranks.get(boot, 0) - BOOTS_MAX
        if over > 0:
            self._set_boots(self._boots[over:])

    def _save(self):
        now, saved = self._journal.now(), self._saved
        times = [*self._times, *span(self._kept.moment(), now)]
        if saved is not None and saved.boot == now.boot:
            # What the clock would say, had nobody set it.
            times.append(max(1, saved.set + now.up))
        self._saved = now
        if self._kept.boot != now.boot:
            times.append(max(1, now.set))
        self._times = [min(times), max(times)]
        self._saved_under = _digest(self._token())
        kept = {
            **dict(zip(("cursor", "t", "boot", "up"), self._kept)),
            "units": self._units,
            "holes": self._owed,
            "holes_wait": self._holes_wait,
            "boots": self._boots,
            "times": self._times,
            "saved": self._saved,
            "set_at": self._set_at,
            "turned_on": self._turned_on,
            "from_present": self._from_present,
            "key": self._saved_under,
        }
        data = json.dumps(kept).encode()
        try:
            # On the disk before it takes the name: a power cut leaves the old
            # one or this one.
            replace_file(self._path, data, temp_name=CURSOR_TEMP, durable=True)
        except OSError as e:
            self._say("file", f"log_lines: {CURSOR_FILE}: {type(e).__name__}")

    # --- Reading -----------------------------------------------------------

    def _add_hole(self, times, why, joined=False):
        """*joined*: one with the last one, unless a line was stored between
        the two."""
        start, end = times
        joined = joined and not self._stored_since
        self._stored_since = False
        if self._holes:
            last = self._holes[-1]
            joined = joined or start == last[0] or last[0] < start < last[1]
            if last[2] == why and joined or len(self._holes) >= HOLES_MAX:
                last[0], last[1] = min(last[0], start), max(last[1], end)
                return
        self._holes.append([start, end, why])

    def _read(self, asked, units):
        """Read on from the place, up to a batch."""
        now, until = time.monotonic(), self._until
        boot = self._place.boot
        over = boot != until.boot  # nothing more comes in it
        end = None
        if not over and self._is_time_to_move(now):
            end, _ = self._last(until)
        self._read_before(units)
        entries = self._from_the_place(units, until)
        try:
            first = next(entries, None)
            # Asked once this journalctl has opened the files that it reads.
            looks = first or over or self._is_time_to_move(now)
            if looks and self._look_for_deleted(over):
                self._more = True
                return
            first = self._past_lost(first, entries, until)
            if first is LOST or self._is_too_late(first, entries, asked, over):
                self._more = True
                return
            some = [] if first is None else [first]
            lines, ended, seen = self._fill(chain(some, entries), asked, until)
        finally:
            entries.close()
        if ended and not seen:
            if over:
                self._to_next_boot(False)
            elif end is not None:
                self._place, self._moved_at = self._place.then(end), now
        self._more = over or not ended
        if lines or self._holes:
            batch = Batch(lines, [], self._place, self._more)
            self._todo.append(batch)
            if not (lines and self._holes_wait):
                self._give_holes(batch)
            self._oldest = lines[0].born if lines else None
        else:
            self._oldest = None
            self._settle(self._place)

    def _from_the_place(self, units, until):
        """The entries after the place, of its own boot, that were settled at
        *until*."""
        entries = self._journal.after(self._place, units, self._place.boot)
        try:
            for entry in entries:
                if entry is not LOST and not self._is_settled(entry, until):
                    return
                yield entry
        finally:
            entries.close()

    def _is_time_to_move(self, now):
        return now - self._moved_at >= MOVE_EVERY

    def _read_before(self, units):
        """What may be under way at the place, a key or a line in several
        entries, of the services of which nothing was read yet: their last
        entries read again, for the masking alone."""
        new = [unit for unit in units if unit in self._unread]
        cursor, boot = self._place.cursor, self._place.boot
        if not new or cursor is None:
            self._unread.clear()
            return
        held = self._following.under_way()
        before = self._last_before(cursor, new, boot)
        seen = {entry.stream for entry, _ in before}
        # A line that was cut can go on much later.
        for marks in CUT_LINES:
            for entry, is_read in self._last_before(cursor, new, boot, *marks):
                if entry.stream not in seen:
                    seen.add(entry.stream)
                    self._go_on_after(entry, is_read)
        for entry, is_read in reversed(before):
            self._share.keep()
            self._go_on_after(entry, is_read)
        # Held since its service left the list: what was read again is a part of
        # what came since, or what was read already.
        for stream in held & seen & self._following.under_way():
            self._following.lose(stream)
        self._unread.clear()

    def _go_on_after(self, entry, is_read):
        if is_read:
            self._following.read(entry)
        else:
            self._following.lose(entry.stream)

    def _last_before(self, *of):
        """The ENTRIES_BEFORE entries of before a place, the last one first, and
        whether each was read. One too long for that is known by its place
        alone, and left out when nobody can say that one."""
        before = self._first_of(self._journal.before(*of))
        places = []
        if LOST in before:
            places = self._first_of(self._journal.places_before(*of))
        found = [
            (entry, True) if entry is not LOST else (place, False)
            for entry, place in zip_longest(before, places[: len(before)])
        ]
        return [one for one in found if one[0] not in (None, LOST)]

    def _first_of(self, entries):
        first = []
        try:
            for entry in islice(entries, ENTRIES_BEFORE):
                self._share.keep()
                if entry is not LOST:
                    entry = entry._replace(text=shortened(entry.text))
                first.append(entry)
        finally:
            entries.close()
        return first

    def _look_for_deleted(self, over):
        """What the machine deleted after the place, before we read it: a hole.
        True when the place moved, so that the reading begins again. *over*:
        its boot is."""
        place = self._place
        boot = place.boot
        try:
            left = self._journal.first_from(place.cursor, boot)
            is_empty = left is None
        except TooLong:  # not the one of the place, which was read
            left, is_empty = None, False
        if is_empty and (over or place.cursor is not None):
            # Nothing of that boot is as late as the place.
            if over:
                self._to_next_boot(True)
                return True
            self._to_present()
            ends = self._place.moment(), self._journal.now()
            self._add_hole(self._dates(place, *ends), "rotated")
            files = self._journal.files()
            self._told |= {file.id for file in files}
            return True
        gone = not is_empty and place.cursor and not (left and place.is_of(left))
        if gone and place.cursor not in self._told:
            self._told.add(place.cursor)
            until = left.moment() if left else self._journal.now()
            self._add_hole(self._dates(place, until), "rotated")
        self._look_at_files(place, left)
        return False

    def _look_at_files(self, place, left):
        """journald deletes the oldest file first, whoever it is of, so what
        came after the place can be gone while its own entry is there. *left*:
        that entry, or the first one after it."""
        files, now = self._journal.files(), self._journal.now()
        if not files and left is not None:  # nothing says what is gone
            self._add_hole(self._dates(place, now), "rotated", joined=True)
        since, _ = self._dates(place, now)
        if place.boot != now.boot:  # whatever the clock said before it
            since = min(since, now.set)
        count, at = left.number() if left and place.cursor else ("", 0)
        oldest = {}
        for file in files:
            key = file.folder, file.writes, file.numbered
            if key not in oldest or (file.head or 0) < (oldest[key].head or 0):
                oldest[key] = file
        ours = {folder for folder, _, numbered in oldest if numbered == count}
        # What began after the place, and has its first entry. The system's
        # does after an unclean stop, when journald numbers anew, from 1 on.
        began = {
            key
            for key, file in oldest.items()
            if file.head is None and key[2] != count and (file.head_t or now.t) >= since
        }
        older = {key[:2] for key in oldest.keys() - began}
        anew = any(folder in ours for folder, of, _ in began if of == "system")
        if not anew and any(key[1:] == ("system", count) for key in oldest):
            # Each entry has a higher number than those of the system before
            # it, in whatever file: all that these had is of before the place,
            # and what comes in them is after it.
            self._told |= {
                file.id
                for file in files
                if file.head_t is None and file.folder in ours and file.tail < at
            }
        for key, file in oldest.items():
            if file.id in self._told:
                continue
            if key in began:  # not the first one of all, after such a stop
                gone = anew and file.folder in ours and key[:2] not in older
            elif file.head is None:
                gone = False
            elif file.numbered == count:
                gone = file.head > at + 1
            else:  # an empty one can have had some until now
                gone = (file.head_t or now.t) >= since
            if gone:
                self._told.add(file.id)
                first = now if file.head_t is None else Moment(file.head_t, "", None)
                self._add_hole(self._dates(place, first), "rotated")

    def _to_next_boot(self, lost):
        """From the end of a boot that is over to the start of the next one.
        *lost*: what it had after the place is not there any more. A boot that
        left nothing is a hole too."""
        place, now = self._place, self._journal.now()
        rank = self._ranks.get(place.boot, -1)
        for boot in self._boots[rank + 1 :]:  # noqa: E203
            since = now.set
            try:
                first = self._journal.first_from(None, boot)
            except TooLong:  # it is not empty: after this one, nobody knows when
                since = since if boot == now.boot else place.t
                break
            if first is not None:
                since = first.set
            if first is not None or boot == now.boot:
                break
            lost = True
        self._move_to(Place(None, since, boot, 0))
        if lost:
            # When that boot ended nobody knows, for the clock can be behind
            # after a power cut.
            times = [place.t, *self._times]
            times.append(max(times) + SAVE_EVERY * 1_000_000)
            self._add_hole((min(times), max(*times, self._place.t)), "rotated")

    def _past_lost(self, first, entries, until):
        """The next one of *entries*, *first* and those after it being too long
        to be read: the place is then past these, over a hole. LOST when there
        are too many for one reading."""
        started, count = time.monotonic(), 0
        while first is LOST:
            self._share.keep()
            count += 1
            if count >= SCAN_MAX or time.monotonic() - started > BUILD_MAX:
                break
            first = next(entries, None)
        if count:
            next_one = [] if first in (None, LOST) else [first.moment()]
            of = self._place, count, self._following, until
            self._place = self._past(*of, *next_one)
        return first

    def _past(self, place, count, following, until, *others):
        """Right after the *count* entries that come after *place*, too long to
        be read: a hole, dated by themselves, else by what is around them. What
        they left under way is not known."""
        boot = place.boot
        passed = self._journal.passed(place, self._units, count, boot)
        dated = bool(passed)
        passed = [entry for entry in passed if self._is_settled(entry, until)]
        for entry in passed:
            following.lose(entry.stream)
        if passed:
            times = [entry.t for entry in passed]
            self._add_hole((min(times), max(times)), "refused")
            for entry in passed:
                place = place.then(entry)
            return place
        if dated:  # settled at the next reading
            return place
        if others:
            self._add_hole(span(place.moment(), *others), "refused")
            return place
        over = boot != until.boot
        try:
            last = self._journal.last_of(boot) if over else self._last(until)[0]
        except TooLong:  # one of these, and that boot is over
            last = None
        if last is None or (last.up or 0) <= (place.up or 0):
            if over:
                self._add_hole(self._dates(place, until), "refused")
            return place
        self._add_hole(span(place.moment(), last.moment()), "refused")
        return last.place()

    def _is_too_late(self, first, entries, asked, over):
        """Whether the first entry not read yet is too old to be sent, the
        place then moved on, over a hole. *over*: its boot is, and others may
        come after it."""
        now = time.monotonic()
        if first is None:
            if not over:
                self._base, self._left_at = 0.0, None
            return False
        late = now - first.born
        if self._base is None:
            self._base = late
        if self._left_at is not None:
            self._base += now - self._left_at
            self._left_at = None
        self._base = min(self._base, late)
        if late > asked.catch_up_s:
            self._skip(first, entries, now - self._reach(asked))
        elif late - self._base > LATE_MAX:
            was_set = over or self._was_set_since(self._place)
            self._to_present()
            dates = [*span(first.moment(), self._place.moment())]
            dates += self._times if was_set else []
            self._add_hole((min(dates), max(dates)), "rate")
            self._base = 0.0
        else:
            return False
        return True

    @staticmethod
    def _reach(asked):
        """How far back to go on from what is too late: a little less than
        allowed, or the next one would already be too late again."""
        return asked.catch_up_s - min(60, asked.catch_up_s / 10)

    def _skip(self, first, entries, born):
        """Over the entries written before *born*, one by one: the machine's
        clock cannot tell where they end."""
        started = time.monotonic()
        times, count, seen, boot = [first.t], 0, 0, self._place.boot
        place = self._place.then(first)
        try:
            for entry in entries:
                self._share.keep()
                seen += 1
                if seen >= SCAN_MAX or time.monotonic() - started > BUILD_MAX:
                    break
                if entry is LOST:
                    count += 1
                    continue
                if entry.born >= born:
                    break
                if count:
                    passed = self._journal.passed(place, self._units, count, boot)
                    times += [one.t for one in passed]
                times, count = [min(times), max(times), entry.t], 0
                place = place.then(entry)
        except JournalError:
            pass  # on from there at the next reading
        self._active = True
        self._move_to(place)
        self._add_hole((min(times), max(times)), "behind", joined=True)

    def _fill(self, entries, asked, until):
        """(the lines of a batch, whether the journal had no more, how many
        entries were read). Moves the place, and what is followed, to its end,
        never between two entries of one microsecond unless they fill it."""
        lines, size, seen, lost, ended = [], 0, 0, 0, False
        place, following, last_t = self._place, self._following, None
        mark = (0, place, following)  # as it was before last_t
        started = time.monotonic()
        try:
            for entry in entries:
                self._share.keep()
                spent = time.monotonic() - started > BUILD_MAX
                if entry is LOST:
                    lost += 1
                    if spent or seen + lost >= SCAN_MAX:
                        break
                    continue
                if lost:
                    others = [entry.moment()]
                    place = self._past(place, lost, following, until, *others)
                    lost = 0
                before, then = following.copy(), place.then(entry)
                try:
                    line = self._line(entry, following, asked.line_bytes, then)
                except Exception as e:
                    # Its type alone: its text can quote the line.
                    self._say("line", f"log_lines: a line: {type(e).__name__}")
                    self._add_hole((entry.t, entry.t), "refused")
                    line = None
                full = line and lines and size + line.size > asked.batch_bytes
                full = full or len(lines) == asked.batch_lines
                full = full or seen >= SCAN_MAX
                if full or spent and seen:
                    if entry.t == last_t and mark[0]:
                        del lines[mark[0] :]  # noqa: E203
                        place, following = mark[1:]
                    else:
                        following = before
                    break
                if entry.t != last_t:
                    mark, last_t = (len(lines), place, before), entry.t
                seen += 1
                place = then
                if line:
                    lines.append(line)
                    size += line.size
            else:
                ended = True
        except JournalError:
            pass  # what was read before leaves; on from there at the next one
        else:
            if lost:
                place = self._past(place, lost, following, until)
        if seen:
            self._active = True
            self._moved_at = time.monotonic()
        self._place, self._following = place, following
        return lines, ended, seen

    def _is_new(self, entry):
        """Whether it was written since its service was asked for. Told by the
        clock of its boot, which nobody can set, or by the order of the boots;
        one that neither can tell is a hole."""
        since = self._units.get(entry.unit)
        if since is None:
            return False
        if entry.boot != since.boot:
            return self._ranks[entry.boot] > self._ranks.get(since.boot, -1)
        if entry.up is None:
            self._add_hole((entry.t, entry.t), "behind")
            return False
        return entry.up >= since.up

    def _line(self, entry, following, line_bytes, place):
        """The Line of an entry, None for one that is not sent: empty, or of
        before its service was asked for."""
        read = following.read(entry)
        if not read.text or not self._is_new(entry):
            return None
        text, was_cut = read.masked(line_bytes)
        wire = {"t": entry.t, "u": entry.unit}
        if entry.priority is not None:
            wire["p"] = entry.priority
        if entry.ident:
            wire["i"] = ident(entry.ident)
        if entry.pid is not None:
            wire["pid"] = entry.pid
        wire["m"] = text
        if was_cut:
            wire["x"] = True
        return Line(wire, len(text.encode()), entry.born, place)

    # --- Sending -----------------------------------------------------------

    def _room(self, asked):
        """(seconds until the minute's rate has room, *asked* with batches of
        what is left of it). A quarter of the rate is room enough."""
        now = time.monotonic()
        while self._sent and now - self._sent[0][0] >= 60:
            self._sent.popleft()
        lines = asked.minute_lines - sum(sent[1] for sent in self._sent)
        size = asked.minute_bytes - sum(sent[2] for sent in self._sent)
        some_lines = min(asked.batch_lines, max(1, asked.minute_lines // 4))
        some_bytes = min(asked.batch_bytes, max(1, asked.minute_bytes // 4))
        wait = 0.0
        for when, sent_lines, sent_size in self._sent:
            if lines >= some_lines and size >= some_bytes:
                break
            lines, size, wait = lines + sent_lines, size + sent_size, when + 60 - now
        return wait, asked._replace(
            batch_lines=min(asked.batch_lines, lines),
            batch_bytes=min(asked.batch_bytes, size),
        )

    def _send(self, asked, units, answers):
        batch = self._todo[0]
        now = time.monotonic()
        if batch.lines and now - batch.lines[0].born > asked.catch_up_s:
            self._leave_old(batch, now - self._reach(asked))
            return 0
        self._cut(batch, units)
        if not batch.lines and not batch.holes:
            self._seq += 1
            self._taken(batch)
            return 0
        self._oldest = batch.lines[0].born if batch.lines else None
        body = {
            "v": 1,
            "stream": self._stream,
            "seq": self._seq,
            "source": "journal",
            "sent_at": time.time_ns() // 1_000_000,
            "masking": REDACTION_VERSION,
            "lines": [line.wire for line in batch.lines],
        }
        if batch.holes:
            body["holes"] = [
                {"from": start, "to": end, "why": why}
                for start, end, why in batch.holes
            ]
        data = json.dumps(body, ensure_ascii=False, separators=(",", ":")).encode()
        packed = gzip.compress(data, compresslevel=GZIP_LEVEL)
        if len(data) > INFLATED_MAX_BYTES or len(packed) > SENT_MAX_BYTES:
            self._halve(batch)
            return 0
        del data, body
        if not self._is_still_asked(units, answers):
            return 0  # the next step looks at what changed
        self._active = True
        answer = self._door.post(packed, self._token(), asked.address)
        if self.stopped():
            # A 200 is worth its place on the disk all the same.
            if self._is_stored(answer):
                self._stored(batch, answer)
            return 0
        return self._heard(answer, batch, asked, answers)

    def _is_still_asked(self, units, answers):
        """Whether neither the server nor this machine said anything since this
        step began, for a question to the journal can take long."""
        with self._lock:
            if self._answers != answers:
                return False
            asked = self._asked
        return allowed_units(asked.units)[0] == units

    def _leave_old(self, batch, born):
        """Its lines written before *born*, the first ones, may not leave any
        more: a hole, and on from there. Never back to the place kept, where
        the same ones may be read again."""
        old = list(takewhile(lambda line: line.born < born, batch.lines))
        times = [line.wire["t"] for line in old]
        self._holes = batch.holes + self._holes
        self._add_hole((min(times), max(times)), "behind", joined=True)
        batch.lines, batch.holes = batch.lines[len(old) :], []
        # Not the number of what was tried before: it may have been taken.
        self._seq += 1
        self._active = True
        if not batch.lines:
            self._taken(batch)
        elif not self._holes_wait:
            self._give_holes(batch)

    def _is_stored(self, answer):
        """A 200 of the door's own: a page that a proxy answers is none."""
        seq = answer.body.get("seq")
        return answer.status == 200 and type(seq) is int and seq == self._seq

    def _heard(self, answer, batch, asked, answers):
        # A 401 is one whatever its body says.
        error = None if answer.status == 401 else answer.body.get("error")
        if self._is_stored(answer):
            self._stored(batch, answer)
            return 0 if self._todo or batch.more else self._hold(self._pace_now(asked))
        if answer.status == 400:
            self._drop(batch)
            self._count(batch)
            self._seq += 1
            self._say("refused", "log_lines: a batch was refused as unreadable")
            return self._hold(asked.wait_s)
        if answer.status == 413:
            self._halve(batch)
            self._seq += 1
            return self._hold(AFTER_TOO_LARGE)
        if answer.status == 401 or answer.status == 403 and error in ("off", "agent"):
            if error == "off":
                with self._lock:
                    self._closed = True
                self._forget()
            self._too_old = error == "agent"
            self._refused_at = answers
            self._be("refused")
            self._leave()
            return None
        self._be("waiting")
        if answer.status == 429:
            wait = answer.retry_after
            usual = RATE_WAIT
            if error == "day":
                # On from the present, without a hole for it. Those that came
                # before are still said.
                carried = [hole for batch in self._todo for hole in batch.holes]
                self._holes = carried + self._holes
                self._leave_batch()
                # The place is not read from again: they are not found twice.
                self._owed = [list(hole) for hole in self._holes]
                self._from_present, usual = True, DAY_WAIT
                self._save()  # an agent that starts again keeps to it
            if wait is None or wait >= RETRY_FIRST:
                return self._hold(min(wait or usual, DAY_WAIT_MOST))
            # "At once", again and again, would be a loop: as without an answer.
        if answer.status is None:
            self._say(
                "silent",
                f"log_lines: the address of the log lines, {asked.address.host},"
                " does not answer. The lines wait in the journal; the metrics are"
                " sent apart",
            )
        self._leave()
        self._failures += 1
        wait = min(RETRY_MOST, RETRY_FIRST * 2 ** min(self._failures - 1, 10))
        low, high = 1 - RETRY_RANDOM, 1 + RETRY_RANDOM
        spread = random.uniform(low, high)  # nosec B311  # spreads tries, no secret
        return self._hold(wait * spread)

    def _count(self, batch):
        size = sum(line.size for line in batch.lines)
        self._sent.append((time.monotonic(), len(batch.lines), size))

    def _taken(self, batch):
        """Done with *batch*, the first one: the place it leads to is the one
        to keep, and so are the holes that it did not carry."""
        self._todo.popleft()
        self._settle(batch.place)
        self._save()
        if self._todo and self._todo[0].lines:
            self._oldest = self._todo[0].lines[0].born
        else:
            self._oldest = batch.lines[-1].born if batch.more and batch.lines else None

    def _stored(self, batch, answer):
        self._count(batch)
        self._seq += 1
        self._failures, self._holes_wait, self._barren = 0, False, 0
        self._stored_since = self._stored_since or bool(batch.lines)
        wait = answer.body.get("wait_s")
        if type(wait) is int:
            self._pace = (min(max(wait, 1), WAIT_MOST), time.monotonic())
        self._taken(batch)
        self._be("ok")

    def _drop(self, batch):
        """Never the same bytes again. Its hole goes with the next one, and so
        do those it carried. When a batch that carried some is refused, the
        next lines go without them, until a batch is taken: what cannot be
        read may be one of them."""
        self._holes_wait = self._holes_wait or bool(batch.holes)
        self._holes = batch.holes + self._holes
        if batch.lines:
            times = [line.wire["t"] for line in batch.lines]
            self._add_hole((min(times), max(times)), "refused", joined=True)
        self._taken(batch)
        self._oldest = None
        if self._todo and not self._holes_wait:
            self._give_holes(self._todo[0])

    def _give_holes(self, batch):
        room = max(0, HOLES_SENT - len(batch.holes))
        batch.holes += self._holes[:room]
        self._holes = self._holes[room:]

    def _halve(self, batch):
        """In two, between two microseconds where that can be, down to one
        line, which is then a hole."""
        lines = batch.lines
        if len(lines) < 2:
            self._drop(batch)
            return
        middle = len(lines) // 2
        between = [
            at
            for at in range(1, len(lines))
            if lines[at].wire["t"] != lines[at - 1].wire["t"]
        ]
        at = min(between, key=lambda at: abs(at - middle), default=middle)
        self._todo.popleft()
        self._todo.appendleft(Batch(lines[at:], [], batch.place, batch.more))
        first = Batch(lines[:at], batch.holes, lines[at - 1].place, True)
        self._todo.appendleft(first)
