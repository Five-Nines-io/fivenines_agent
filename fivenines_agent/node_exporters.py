"""The node_exporters this agent reads for its neighbours.

The server's config carries a top-level list, config["node_exporter_targets"],
and beside it the families to send back, config["node_exporter_families"]; the
payload answers with data["node_exporters"], one entry per read that ended. The
contract is docs/designs/node-exporter.md in the server repo, replayed from
tests/fixtures/node_exporter_contract_payload.json. What a target is and how it
is read: node_exporter_read.py.

NodeExporters decides when each target is read and which reads leave, on three
CheckSchedulers, each with threads of its own:

- live: every target starts there, and the tick waits for it a little;
- silent: a target whose last reads each held a thread for a while (nothing
  answers, a name that does not resolve) moves there, so that it never delays
  the ones that answer. Never waited for;
- test: the entries marked `once`, each read once per id and version. A person
  is waiting for those, and the tick is not.

A target changes lane at one of its turns, and only with nothing of it under
way: no read is dropped, repeated or put off by the move.

A read that ends late is kept, unlike a ping of uptime_checks: it carries its
own date, and fills a chart.
"""

import functools
import heapq
import json
import math
import os
import zlib
from typing import NamedTuple

from fivenines_agent.check_scheduler import DNS_FAILED, Check, CheckScheduler
from fivenines_agent.debug import log
from fivenines_agent.node_exporter_read import (
    FAILED,
    INVALID_TARGET,
    NOT_SCRAPED,
    SCRAPED,
    Answer,
    Reader,
    families,
    number,
    target,
)
from fivenines_agent.server_address import NODE_EXPORTER_SWITCH, is_yes
from fivenines_agent.uptime_checks import HARVEST_DEADLINE

OVER_LIMIT = "over_limit"
SWITCHED_OFF = "switched_off"

# Targets read, the first ones, and as many tests: the rest is over_limit.
MAX_TARGETS = 300
MAX_TESTS = 300
# Entries looked at, and entries sent in one payload: the server reads no more.
MAX_ENTRIES = 1500
MAX_OPAQUE_CHARS = 64
MAX_INTERVAL = 1 << 31
# An entry whose interval is unusable answers invalid_target this often.
DEFAULT_INTERVAL = 60
# The server refuses a whole /collect over 32 MB, the agent's own metrics with
# it: the block stays under half of that, in JSON.
MAX_BLOCK_BYTES = 16 * 1024 * 1024
# Reads of one target that wait for room in a payload.
MAX_WAITING = 3
# Payloads in a row without room for every read, before it is said.
CROWDED_AFTER = 3
# While /collect does not answer, payloads queue up in memory, and 100 of them
# with 300 large servers each would weigh hundreds of MB. Past the first figure
# the reads wait here instead, MAX_WAITING of each target, until the queue is
# under the second. The payload that passes it is whole: the queue can hold
# QUEUE_STOP and one block more, which is some 5 MB compressed at most. The
# agent's own metrics are queued all along.
QUEUE_STOP = 64 * 1024 * 1024
QUEUE_RESUME = 48 * 1024 * 1024

# What the reads that wait here may hold, compressed: 300 servers of 2,000
# samples keep their 3 reads in 24 MB, and one page can be 1.6 MB. Said when
# reads are dropped for it, and when what is held is under the second figure.
# Not in it: the reads of the tick itself, unpacked until results() is over, some
# 0.3 MB each for those servers, and 3.5 MB for the largest page.
MAX_WAITING_BYTES = 64 * 1024 * 1024
WAITING_RESUME = 48 * 1024 * 1024
# The CPU of the last good read of each target stays in memory for the next one,
# compressed too. Beyond this, in JSON, it is not kept: 1,024 threads take under
# 350 kB. 300 targets hold 100 MB at most, 2 MB when they have 64 threads.
MAX_CPU_BYTES = 400 * 1024

SILENT_THREADS = 15
# In each lane, more than uptime_checks takes: a list of 300 names behind a
# resolver that is dead keeps every one of them for its whole patience.
LOOKUPS = 25

# A failed read that lasted this long held a thread for nothing. The shortest
# timeout is 1 second, and a machine that is off says so after some 3.
HOLDS = 1
# After this many of them in a row, a target is silent.
SILENT_AFTER = 2
# The server says that a machine is down at the 4th failed read: until then a
# silent target is read as often as a live one.
PROMPT_FAILURES = 4
# Nobody is put off for longer than this between two turns, whatever else waits.
# A turn can still wait for a thread: 15 of them read 300 targets of 10 seconds
# in that time, not 300 of 30.
MAX_WAIT = 300
# What a name that does not resolve holds its thread for: the system's own
# patience, not check_scheduler's.
LOOKUP_HOLD = 20

# CPU is the one figure that takes two reads.
CPU_FAMILIES = ("node_cpu_seconds_total", "node_cpu_guest_seconds_total")
BOOT_FAMILY = "node_boot_time_seconds"
# The kernel works its boot time out again from the clock: it moves by a
# second when the clock is set. No machine starts again this fast.
SAME_BOOT = 10


class _Good(NamedTuple):
    """What the next read needs of the last good one."""

    ended: float
    boot: object
    # Compressed. Empty: more than MAX_CPU_BYTES.
    cpu: bytes


class _State:
    """What is remembered of a target, for one version of it."""

    def __init__(self, version):
        self.version = version
        self.silent = False
        # The tick of its last turn, None before the first.
        self.last_turn = None
        # Turns given that did not end yet.
        self.under_way = 0
        # Failed reads in a row, and those in a row that held a thread.
        self.failures = 0
        self.held = 0
        # What its last failure held, and whether that was a lookup.
        self.cost = 0.0
        self.by_name = False
        # The tick whose payload last took a read of it.
        self.left = -math.inf
        self.good = None


class _Entry(NamedTuple):
    check: Check
    once: bool


class _Read(NamedTuple):
    """A read that waits for its payload."""

    finished: object
    # The payload's dict, or that in JSON, compressed: see _packed.
    entry: object
    weight: int


def _without_values(method):
    """An exception here is a defect of ours, and the agent sends its message
    in its telemetry: it could quote a target. Its type is enough."""

    @functools.wraps(method)
    def call(*args):
        try:
            return method(*args)
        except Exception as e:
            raise RuntimeError(type(e).__name__) from None

    return call


def allowed():
    """The local veto of whoever runs this machine: "off" and no request
    leaves. `.env` is part of the environment (server_address.load_env_file). A
    name behind a byte order mark counts when there is no other: compared as
    bytes, since a locale that is not UTF-8 shows the mark otherwise."""
    value = os.environ.get(NODE_EXPORTER_SWITCH)
    if value is None:
        marked = ("\ufeff" + NODE_EXPORTER_SWITCH).encode()
        named = (v for name, v in os.environ.items() if os.fsencode(name) == marked)
        value = next(named, "")
    return is_yes(value)


class NodeExporters:
    def __init__(self):
        self._reader = Reader()
        self._live = CheckScheduler(lookup_threads=LOOKUPS)
        self._silent = CheckScheduler(SILENT_THREADS, LOOKUPS)
        self._test = CheckScheduler(lookup_threads=LOOKUPS)
        # id -> version of what the config holds, tests included.
        self._held = {}
        self._states = {}
        self._waiting = []
        # The queue of payloads is too heavy to add to.
        self._held_back = False
        # Payloads in a row that had no room for every read.
        self._crowded = 0
        # The reads that wait passed their budget, and are not far under it.
        self._dropping = False
        self._last_problems = None

    @_without_values
    def begin(self, entries, common_families, tick_started, report_interval):
        """Start the reads that are due. `entries` and `common_families` are
        the config's; the next tick starts `report_interval` after this one."""
        # First: what ended since the last tick says who is silent.
        self._take(0, lambda: False)
        read = self._read(entries, families(common_families))
        self._held = {one.check.id: one.check.version for one in read}
        self._waiting = [one for one in self._waiting if self._is_held(one.finished)]
        targets = [one.check for one in read if not one.once]
        states = {}
        for check in targets:
            state = self._states.get(check.id)
            if state is None or state.version != check.version:
                state = _State(check.version)
            states[check.id] = state
        self._states = states
        turns = self._turns(targets, tick_started, report_interval)
        live, silent = [], []
        for check in targets:
            state = states[check.id]
            # The scheduler is told who runs now, not how often.
            check = check._replace(interval=0 if check.id in turns else math.inf)
            (silent if state.silent else live).append(check)
        self._live.begin(live, tick_started)
        self._silent.begin(silent, tick_started)
        self._test.begin([one.check for one in read if one.once], tick_started)

    def forget(self):
        """The config names no target: nothing is kept of any."""
        self._held = {}
        self._states = {}
        self._waiting = []
        self._crowded = 0
        self._dropping = False
        self._last_problems = None
        for lane in (self._live, self._silent, self._test):
            lane.forget()

    @_without_values
    def results(self, tick_started, report_interval, stopped, queued=0):
        """data["node_exporters"]: what ended and did not leave yet, as much as
        a payload may hold. Nothing while the payloads that wait to be sent
        weigh too much, `queued` bytes."""
        # uptime_checks' own deadline: the tick waits once for both.
        wait = min(HARVEST_DEADLINE, report_interval / 2)
        self._take(tick_started + wait, stopped)
        self._line_up()
        self._weigh(queued)
        sent = []
        weight = 0
        for one in [] if self._held_back else self._waiting[:MAX_ENTRIES]:
            weight += one.weight
            if weight > MAX_BLOCK_BYTES:
                break
            offset = one.finished.offset_ms(tick_started)
            sent.append({**_unpacked(one.entry), "offset_ms": offset})
            state = self._states.get(one.finished.check.id)
            if state is not None:
                state.left = tick_started
        del self._waiting[: len(sent)]
        # One at a time, each let go once it is packed.
        for at, one in enumerate(self._waiting):
            self._waiting[at] = _packed(one)
        self._fit()
        self._say_crowded()
        return sent

    def _line_up(self):
        """One read of each target, then a second one of each, a target's own
        in the order they ended. First, the target whose reads left longest
        ago, or never: when a payload has no room for all, each is served in
        turn. The oldest read first would serve the same ones for ever, since
        a read that waits too long makes room for the next of its target."""
        self._waiting.sort(key=lambda one: one.finished.ended)
        places = {}
        order = []
        for one in self._waiting:
            check_id = one.finished.check.id
            place = places[check_id] = places.get(check_id, -1) + 1
            state = self._states.get(check_id)
            # A test, which leaves once.
            left = -math.inf if state is None else state.left
            order.append((place, left, len(order), one))
        self._waiting = [one for _place, _left, _at, one in sorted(order)]

    def _fit(self):
        """Keep the reads that wait under MAX_WAITING_BYTES. First the oldest
        read of the target that holds the most, until each has one; then the
        oldest of all."""
        total = sum(len(one.entry) for one in self._waiting)
        held = {}
        for one in sorted(self._waiting, key=lambda one: one.finished.ended):
            held.setdefault(one.finished.check.id, []).append(one)
        dropped = set()

        def drop(one):
            nonlocal total
            total -= len(one.entry)
            dropped.add(one.finished.run)

        most = [_most(check_id, reads) for check_id, reads in held.items()]
        heapq.heapify(most)
        while total > MAX_WAITING_BYTES and most:
            check_id = heapq.heappop(most)[-1]
            if len(held[check_id]) > 1:
                drop(held[check_id].pop(0))
                heapq.heappush(most, _most(check_id, held[check_id]))
        last = [reads[0] for reads in held.values()]
        for one in sorted(last, key=lambda one: one.finished.ended):
            if total > MAX_WAITING_BYTES:
                drop(one)
        self._waiting = [
            one for one in self._waiting if one.finished.run not in dropped
        ]
        self._say_dropping(bool(dropped), total)

    def _say_dropping(self, dropped, total):
        if dropped and not self._dropping:
            self._dropping = True
            log(
                f"node_exporters: the reads that wait pass {MAX_WAITING_BYTES >> 20} "
                "MB, the oldest are dropped, first of the servers that hold the most",
                "warn",
            )
        elif self._dropping and total <= WAITING_RESUME:
            self._dropping = False
            log("node_exporters: reads are no longer dropped", "info")

    def _say_crowded(self):
        if self._held_back:
            return
        if self._waiting:
            self._crowded += 1
            if self._crowded == CROWDED_AFTER:
                log(
                    "node_exporters: the reads do not all fit in a payload, "
                    f"{len(self._waiting)} wait, the last {MAX_WAITING} of each target",
                    "warn",
                )
            return
        if self._crowded >= CROWDED_AFTER:
            log("node_exporters: the reads all fit in a payload again", "info")
        self._crowded = 0

    def _weigh(self, queued):
        """Whether the queue takes reads: two edges, so that it does not
        change its mind at every tick."""
        held_back = queued > (QUEUE_RESUME if self._held_back else QUEUE_STOP)
        if held_back == self._held_back:
            return
        self._held_back = held_back
        if held_back:
            log(
                f"node_exporters: {queued >> 20} MB wait to be sent, reads are "
                f"kept here, the last {MAX_WAITING} of each target",
                "warn",
            )
        else:
            log("node_exporters: reads are sent again", "info")

    # The config.

    def _read(self, entries, common):
        """The config's entries, the unusable ones refused."""
        read = []
        seen = set()
        counts = {False: 0, True: 0}
        dropped = 0
        switched_off = not allowed()
        for entry in entries[:MAX_ENTRIES]:
            if (
                not isinstance(entry, dict)
                or not _opaque(entry.get("id"))
                or not _opaque(entry.get("version"))
                or entry["id"] in seen
            ):
                dropped += 1
                continue
            seen.add(entry["id"])
            once = entry.get("once") is True
            counts[once] += 1
            refused = None
            if switched_off:
                refused = SWITCHED_OFF
            elif counts[once] > (MAX_TESTS if once else MAX_TARGETS):
                refused = OVER_LIMIT
            read.append(_Entry(self._check(entry, once, common, refused), once))
        refusals = [one.check.refused for one in read]
        self._report_problems(
            len(entries),
            dropped + max(len(entries) - MAX_ENTRIES, 0),
            refusals.count(INVALID_TARGET),
            refusals.count(OVER_LIMIT),
            refusals.count(SWITCHED_OFF),
        )
        return read

    def _check(self, entry, once, common, refused):
        interval = entry.get("interval")
        usable = once or number(interval, 1, MAX_INTERVAL)
        check = Check(
            id=entry["id"],
            version=entry["version"],
            # One turn, the first, for a test.
            interval=(
                math.inf
                if once
                else min(interval, MAX_WAIT) if usable else DEFAULT_INTERVAL
            ),
            refused=refused,
        )
        if refused is not None:
            return check
        what = target(entry, common) if usable else None
        if what is None:
            return check._replace(refused=INVALID_TARGET)
        read = functools.partial(self._reader.read, what)
        return check._replace(host=what.host, run=read)

    def _report_problems(self, *problems):
        """Counts only, once per change: an entry holds addresses and
        passwords."""
        if problems == self._last_problems:
            return
        self._last_problems = problems
        total, dropped, refused, over_limit, switched_off = problems
        if switched_off:
            log(
                f"node_exporters: {NODE_EXPORTER_SWITCH} is off or cannot be read, "
                f"{total} entries refused",
                "warn",
            )
        if dropped or refused or over_limit:
            log(
                f"node_exporters: of {total} entries, {dropped} dropped (no usable "
                f"id or version, sent twice, or past the {MAX_ENTRIES}th), {refused} "
                f"refused (invalid_target), {over_limit} over the limit of "
                f"{MAX_TARGETS} targets and {MAX_TESTS} tests",
                "error",
            )

    # Whose turn it is.

    def _turns(self, targets, now, report_interval):
        """The ids of the targets that get a turn now, their lane settled."""
        turns = set()
        silent = []
        # Those that join the silent lane now: a scheduler reads at once a check
        # it did not hold, so that turn is theirs whatever the room.
        moved = set()
        for check in targets:
            state = self._states[check.id]
            if check.refused is not None:
                # The scheduler drops its read, which will never be counted as
                # ended: not even when it is allowed again within its interval.
                state.under_way = 0
            if check.refused is not None and state.silent:
                # The live lane answers.
                state.silent = False
                state.last_turn = None
            elif state.last_turn is not None:
                if now - state.last_turn < check.interval:
                    continue
            if check.refused is None and not state.under_way:
                silent_before = state.silent
                state.silent = state.held >= SILENT_AFTER
                if state.silent and not silent_before:
                    moved.add(check.id)
            if state.silent:
                silent.append((state.last_turn, check.id))
            else:
                turns.add(check.id)
        turns.update(self._silent_turns(silent, moved, now, report_interval))
        for check_id in turns:
            state = self._states[check_id]
            state.last_turn = now
            state.under_way += 1
        return turns

    def _silent_turns(self, due, moved, now, report_interval):
        """Those of `due` that get a turn, the longest unread first. The lane
        has few threads: a target that nobody waits for any more is put off
        when they have enough to do until the next tick, and nothing is said
        of that turn, nor of one whose read is still under way."""
        room = {
            False: SILENT_THREADS * report_interval,
            True: LOOKUPS * report_interval,
        }
        for state in self._states.values():
            if state.silent and state.under_way:
                room[state.by_name] -= state.cost
        put_off = []
        for last_turn, check_id in sorted(due):
            state = self._states[check_id]
            if state.under_way:
                continue
            if (
                check_id in moved
                or state.failures < PROMPT_FAILURES
                or now + report_interval - last_turn > MAX_WAIT
            ):
                room[state.by_name] -= state.cost
                yield check_id
            else:
                put_off.append(check_id)
        for check_id in put_off:
            state = self._states[check_id]
            if room[state.by_name] >= state.cost:
                room[state.by_name] -= state.cost
                yield check_id

    # What ended.

    def _is_held(self, finished):
        return self._held.get(finished.check.id) == finished.check.version

    def _take(self, until, stopped):
        """Keep what ended, waiting for the live targets alone."""
        finished = self._live.finished(until, stopped)
        finished += self._silent.finished(0) + self._test.finished(0)
        for one in sorted(finished, key=lambda one: one.ended):
            if self._is_held(one):
                self._keep(one)

    def _keep(self, finished):
        answer = finished.result
        if finished.error is not None:
            # A name that does not resolve is the target's doing, the rest not.
            its_doing = finished.error == DNS_FAILED
            answer = Answer(FAILED if its_doing else NOT_SCRAPED, finished.error)
        check = finished.check
        entry = {
            "id": check.id,
            "version": check.version,
            "run": finished.run,
            "duration_ms": round((finished.ended - finished.started) * 1000),
            "outcome": answer.outcome,
        }
        if answer.outcome == SCRAPED:
            entry["samples"] = answer.samples
            entry["truncated"] = answer.truncated
        else:
            entry["error"] = answer.error
            if answer.error == "tls_error":
                entry["presented_fingerprint"] = answer.presented
        state = self._states.get(check.id)
        if state is not None:
            entry.update(_note(state, finished, answer))
        # The offset is not in it yet.
        weight = len(json.dumps(entry)) + 64
        same = [one for one in self._waiting if one.finished.check.id == check.id]
        if len(same) >= MAX_WAITING:
            self._waiting.remove(min(same, key=lambda one: one.finished.ended))
        # Without its answer, or the samples stay in memory beside _packed's.
        kept = finished._replace(result=None)
        self._waiting.append(_Read(kept, entry, weight))


def _note(state, finished, answer):
    """Remember what a read says of its target. Returns what the entry says of
    the read before it."""
    state.under_way = max(state.under_way - 1, 0)
    if answer.outcome == FAILED:
        lasted = finished.ended - finished.started
        state.failures += 1
        state.held = state.held + 1 if lasted >= HOLDS else 0
        state.by_name = answer.error == DNS_FAILED
        state.cost = LOOKUP_HOLD if state.by_name else lasted
    if answer.outcome != SCRAPED:
        return {}
    state.failures = state.held = 0
    samples = answer.samples
    cpu = {name: samples[name] for name in CPU_FAMILIES if name in samples}
    text = json.dumps(cpu).encode()
    kept = zlib.compress(text, 1) if len(text) <= MAX_CPU_BYTES else b""
    last, state.good = state.good, _Good(finished.ended, _boot_time(samples), kept)
    if last is None or not last.cpu or not _same_boot(last.boot, state.good.boot):
        return {}
    then = _inflated(last.cpu)
    before = {name: then[name] for name in cpu if name in then}
    if not before:
        return {}
    age = round((finished.ended - last.ended) * 1000)
    return {"before": before, "before_age_ms": age}


def _most(check_id, reads):
    """The target that holds the most sorts first, then the oldest read."""
    held = sum(len(one.entry) for one in reads)
    return -held, reads[0].finished.ended, check_id


def _packed(one):
    """A read that did not leave takes a tenth of the room this way."""
    if isinstance(one.entry, bytes):
        return one
    return one._replace(entry=zlib.compress(json.dumps(one.entry).encode(), 1))


def _unpacked(entry):
    return _inflated(entry) if isinstance(entry, bytes) else entry


def _inflated(data):
    return json.loads(zlib.decompress(data))


def _boot_time(samples):
    rows = samples.get(BOOT_FAMILY, {}).get("rows")
    return rows[0][-1] if rows else None


def _same_boot(one, other):
    if one is None or other is None:
        # Asked of neither read, or missing from one: that one cannot be told.
        return one is other
    return abs(one - other) <= SAME_BOOT


def _opaque(value):
    return isinstance(value, str) and 0 < len(value) <= MAX_OPAQUE_CHARS
