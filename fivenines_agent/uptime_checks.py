"""The ping and TCP checks the server assigns to this agent (#494).

The server's config carries a top-level list, config["uptime_checks"]; the
payload answers with data["uptime_checks"], one result per check that ended.
The contract is docs/designs/agent-checks.md in the server repo, replayed from
tests/fixtures/uptime_checks_contract_payload.json.

UptimeChecks is the kind: it reads the entries, knows how to ping and to
connect, writes the results, and decides which are sent. When a check runs is
check_scheduler's business, whether an address may be checked check_address's.

Which results are sent: Link. An instance that loses its own network fails its
pings and its sends together, and those failures, arriving later, would put
every monitor it checks Down for an outage of its own.
"""

import threading
import time
from typing import NamedTuple

from fivenines_agent import icmp, tcp_check
from fivenines_agent.check_address import address_refusal
from fivenines_agent.check_scheduler import DNS_FAILED, Check, CheckScheduler
from fivenines_agent.debug import log
from fivenines_agent.icmp_result import PingUnavailable

# Entries run, the first ones first; the rest answer over_limit.
MAX_ENTRIES = 300
# Entries read at all: the server drops the results past the 1000th.
MAX_SCANNED = 1000
MAX_OPAQUE_CHARS = 64
MIN_INTERVAL = 60
MIN_TIMEOUT = 1
MAX_TIMEOUT = 5
# The tick waits for its checks until this long after it started, or half the
# report interval if shorter.
HARVEST_DEADLINE = 10

PASSED = "passed"
FAILED = "failed"
NOT_CHECKED = "not_checked"

NO_REPLY = "no_reply"
PING_UNAVAILABLE = "ping_unavailable"
OVER_LIMIT = "over_limit"
INVALID_TARGET = "invalid_target"


class Outcome(NamedTuple):
    """What one check found, in the payload's words."""

    outcome: str
    error: object = None
    address: object = None
    rtt_ms: object = None
    sent: object = None
    received: object = None


class Link:
    """Whether results may leave, from how the sends to /collect fare.

    Three rules, applied when a payload is built: one result per check (in
    UptimeChecks.results); one payload of results at a time; and after a send
    that got no answer, nothing until a send is answered, then only the checks
    started after that answer. The payload already built goes as it is.

    Told by the synchronizer's thread, read by the collection loop.
    """

    def __init__(self):
        self._lock = threading.Lock()
        # A send got no answer, and none was answered since.
        self._cut = False
        # When the first answer after the last cut arrived.
        self._back_at = None
        # A payload carrying results is queued or being sent.
        self._carrying = False

    def unanswered(self):
        """An attempt to send to /collect got no HTTP answer."""
        with self._lock:
            self._cut = True

    def answered(self):
        """One got an answer, whatever its status: the network works."""
        with self._lock:
            if self._cut:
                self._cut = False
                self._back_at = time.monotonic()

    def carry(self):
        """A payload carrying results is about to be queued. Returns what to
        call once it is answered, or given up."""
        with self._lock:
            self._carrying = True
        return self._settled

    def _settled(self):
        with self._lock:
            self._carrying = False

    def allowed(self, finished):
        """Those of `finished` that may leave with the payload being built."""
        with self._lock:
            if self._cut or self._carrying:
                return []
            if self._back_at is None:
                return finished
            return [one for one in finished if one.started > self._back_at]


class UptimeChecks:
    def __init__(self):
        self.link = Link()
        self._scheduler = CheckScheduler()
        # id -> version of what the config holds.
        self._held = {}
        self._last_problems = None

    def begin(self, entries, tick_started, can_ping=True):
        """Start the checks that are due. `entries` is config["uptime_checks"],
        `can_ping` false when this account was seen unable to send a ping."""
        checks = self._read(entries, can_ping)
        self._held = {check.id: check.version for check in checks}
        self._scheduler.begin(checks, tick_started)

    def forget(self):
        """The config names no check: a check that comes back runs at once."""
        self._held = {}
        self._last_problems = None
        self._scheduler.forget()

    def close(self):
        self._scheduler.close()

    def results(self, tick_started, report_interval, stopped):
        """data["uptime_checks"]: what ended since the last payload."""
        wait = min(HARVEST_DEADLINE, report_interval / 2)
        finished = [
            one
            for one in self._scheduler.finished(tick_started + wait, stopped)
            if self._held.get(one.check.id) == one.check.version
        ]
        kept = {}
        for one in self.link.allowed(finished):
            told = (_outcome(one), one)
            best = kept.get(one.check.id)
            if best is None or _rank(told) >= _rank(best):
                kept[one.check.id] = told
        return [_wire(outcome, one, tick_started) for outcome, one in kept.values()]

    def _read(self, entries, can_ping):
        """The config's entries as Checks, the unusable ones refused."""
        checks = []
        seen = set()
        dropped = refused = 0
        for entry in entries[:MAX_SCANNED]:
            if (
                not isinstance(entry, dict)
                or not _opaque(entry.get("id"))
                or not _opaque(entry.get("version"))
                or entry["id"] in seen
            ):
                dropped += 1
                continue
            seen.add(entry["id"])
            check = _check(entry, can_ping, len(checks) >= MAX_ENTRIES)
            refused += check.refused == INVALID_TARGET
            checks.append(check)
        self._report_problems(
            len(entries),
            dropped + max(len(entries) - MAX_SCANNED, 0),
            refused,
            max(len(checks) - MAX_ENTRIES, 0),
        )
        return checks

    def _report_problems(self, total, dropped, refused, over_limit):
        """Counts only, once per change: an entry is the server's text."""
        problems = (total, dropped, refused, over_limit)
        if problems == self._last_problems:
            return
        self._last_problems = problems
        if dropped or refused or over_limit:
            log(
                f"uptime_checks: of {total} entries, {dropped} dropped (no usable "
                f"id or version, or sent twice), {refused} refused (invalid_target), "
                f"{over_limit} over the limit of {MAX_ENTRIES}",
                "error",
            )


def _opaque(value):
    return isinstance(value, str) and 0 < len(value) <= MAX_OPAQUE_CHARS


def _number(value, low, high):
    # NaN compares false with everything, and a bool is not a number here.
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and low <= value <= high
    )


def _check(entry, can_ping, over_limit):
    interval = entry.get("interval")
    interval_ok = _number(interval, MIN_INTERVAL, 1 << 31)
    check = Check(
        id=entry["id"],
        version=entry["version"],
        interval=interval if interval_ok else MIN_INTERVAL,
    )
    if over_limit:
        return check._replace(refused=OVER_LIMIT)
    host, timeout = entry.get("host"), entry.get("timeout")
    protocol, port = entry.get("protocol"), entry.get("port")
    if (
        not interval_ok
        or not _number(timeout, MIN_TIMEOUT, MAX_TIMEOUT)
        or address_refusal(host) is not None
    ):
        return check._replace(refused=INVALID_TARGET)
    if protocol == "icmp":
        if not can_ping:
            return check._replace(refused=PING_UNAVAILABLE)
        return check._replace(host=host, run=lambda address: _ping(address, timeout))
    if protocol == "tcp" and isinstance(port, int) and _number(port, 1, 65535):
        return check._replace(
            host=host, run=lambda address: _connect(address, port, timeout)
        )
    return check._replace(refused=INVALID_TARGET)


def _ping(address, timeout):
    # Again: a name can resolve to an address that is refused.
    if address_refusal(address) is not None:
        return Outcome(NOT_CHECKED, INVALID_TARGET)
    try:
        answer = icmp.ping(address, timeout)
    except PingUnavailable as e:
        log(f"uptime_checks: cannot send a ping: {e}", "debug")
        return Outcome(NOT_CHECKED, PING_UNAVAILABLE)
    sent = received = None
    if answer.sent:
        sent, received = answer.sent, len(answer.rtts)
    if answer.rtts:
        mean = sum(answer.rtts) / len(answer.rtts)
        return Outcome(PASSED, None, address, mean, sent, received)
    error = tcp_check.UNREACHABLE if answer.unreachable else NO_REPLY
    return Outcome(FAILED, error, address, None, sent, received)


def _connect(address, port, timeout):
    if address_refusal(address) is not None:
        return Outcome(NOT_CHECKED, INVALID_TARGET)
    answer = tcp_check.tcp_connect(address, port, timeout)
    if answer.error is None:
        return Outcome(PASSED, None, address, answer.rtt_ms)
    return Outcome(FAILED, answer.error, address)


def _outcome(finished):
    if finished.error is None:
        return finished.result
    if finished.error == DNS_FAILED:
        # A failure, as from our regions: "not checked" would alert nobody.
        return Outcome(FAILED, DNS_FAILED)
    return Outcome(NOT_CHECKED, finished.error)


def _rank(told):
    """Newest vote first, else newest not_checked."""
    outcome, finished = told
    return outcome.outcome != NOT_CHECKED, finished.ended


def _wire(outcome, finished, tick_started):
    result = {
        "id": finished.check.id,
        "version": finished.check.version,
        "run": finished.run,
        "outcome": outcome.outcome,
        "offset_ms": finished.offset_ms(tick_started),
    }
    if outcome.rtt_ms is not None:
        result["rtt_ms"] = round(outcome.rtt_ms, 3)
    if outcome.sent is not None:
        result["sent"] = outcome.sent
        result["received"] = outcome.received
    result["address"] = outcome.address
    result["error"] = outcome.error
    return result
