"""The lookup the server asks for: which node_exporters does this Prometheus
read?

The server's config carries a top-level key, config["prometheus_lookup"], while
a lookup waits for its answer; the payload answers with
data["prometheus_lookup"], in one payload, and in a later one only when that one
was not taken. The contract is docs/designs/node-exporter.md in the
server repo, replayed from tests/fixtures/prometheus_lookup_contract.json. What
is asked and how it is read: prometheus_read.py.

A lookup is done once per id and version, on a CheckScheduler of its own. No
tick waits for it, and neither does a stop: one that did not end is asked again
of the next agent, since the config still carries it.
"""

import functools
import json
import math
import time

from fivenines_agent.carried_answer import CarriedAnswer
from fivenines_agent.check_scheduler import DNS_FAILED, Check, CheckScheduler
from fivenines_agent.debug import log
from fivenines_agent.node_exporter_read import (
    FAILED,
    INVALID_TARGET,
    TIMEOUT,
    Reader,
    endpoint,
    refusal,
)
from fivenines_agent.node_exporters import SWITCHED_OFF, allowed, opaque, without_values
from fivenines_agent.prometheus_read import LOOKED, NoList, look

NOT_LOOKED = "not_looked"

# The addresses sent, one in two jobs counted twice, and what the whole block
# weighs in JSON.
MAX_ADDRESSES = 5_000
MAX_BLOCK_BYTES = 900_000

# Two: a lookup nobody asks for any more does not hold back the next one.
_THREADS = 2


class PrometheusLookup:
    def __init__(self):
        self._reader = Reader()
        self._scheduler = CheckScheduler(_THREADS, _THREADS)
        # (id, version) of the lookup the config carries, None without any, and
        # of the last one that ended, with its answer.
        self._held = None
        self._ended = None
        self._answer = CarriedAnswer(None)
        # When the one it carries was first seen, and how long it has.
        self._began = 0.0
        self._timeout = math.inf
        self._unusable = False

    @without_values
    def begin(self, entry, tick_started):
        """Start the lookup of the config's `entry`, unless it was."""
        self._answer.seen(entry)
        usable = (
            isinstance(entry, dict)
            and opaque(entry.get("id"))
            and opaque(entry.get("version"))
        )
        if not usable and not self._unusable:
            log("prometheus_lookup: no usable id or version, not answered", "error")
        self._unusable = not usable
        held = (entry["id"], entry["version"]) if usable else None
        if held != self._held:
            self._held = held
            self._began = time.monotonic()
        if self._held is None or self._held == self._ended:
            self._scheduler.begin([], tick_started)
        else:
            self._scheduler.begin([self._check(entry)], tick_started)

    def forget(self):
        """The config asks for none."""
        self._answer.seen(None)
        self._held = None
        self._unusable = False
        self._scheduler.forget()

    @without_values
    def answer(self):
        """data["prometheus_lookup"] once the lookup ended, else None. The
        payload it goes in calls carry()."""
        for one in self._scheduler.finished(0):
            check = one.check
            if self._held == self._ended or self._held != (check.id, check.version):
                continue
            block = one.result
            if one.error == DNS_FAILED:
                # Not this machine's doing.
                late = one.ended - self._began > self._timeout
                block = {"outcome": FAILED, "error": TIMEOUT if late else DNS_FAILED}
            elif one.error is not None:
                block = {"outcome": NOT_LOOKED, "error": one.error}
            self._end(block, one.ended - one.started)
        lasts = time.monotonic() - self._began
        if self._held not in (None, self._ended) and lasts > self._timeout + 1:
            # Not even its name was looked up: every thread is held.
            self._end({"outcome": FAILED, "error": TIMEOUT}, lasts)
        if self._ended != self._held or not self._answer.ready():
            return None
        return self._answer.block

    def _end(self, block, lasted):
        _say(block)
        self._ended = self._held
        lookup, version = self._held
        self._answer = CarriedAnswer(
            {
                "id": lookup,
                "version": version,
                "duration_ms": round(lasted * 1000),
                **block,
            }
        )

    def carry(self):
        """The payload that holds answer()'s last word is about to be queued.
        Returns what to call once it was sent, or given up."""
        return self._answer.carry()

    def _check(self, entry):
        # One turn, the first.
        check = Check(id=entry["id"], version=entry["version"], interval=math.inf)
        if not allowed():
            return check._replace(refused=SWITCHED_OFF)
        # Any JSON at all is taken for JSON there; /metrics is text.
        what = endpoint(entry, "application/json, text/plain;version=0.0.4")
        if what is None or "?" in what.path or "#" in what.path:
            return check._replace(refused=INVALID_TARGET)
        # It ends by itself in that time, once a thread took it.
        self._timeout = what.timeout
        run = functools.partial(self._look, what, self._began + what.timeout)
        return check._replace(host=what.host, run=run)

    def _look(self, target, deadline, address):
        # Again: a name can resolve to an address that is refused.
        if refusal(address) is not None:
            return {"outcome": NOT_LOOKED, "error": INVALID_TARGET}
        try:
            found = look(self._reader, target, address, deadline)
        except NoList as e:
            return e.answer
        return _cut(found)


def _cut(found):
    """The block that says `found`, within its two limits: the jobs first, each
    whole, then the unanswered. What does not fit is cut there, and nothing
    follows it."""
    block = {
        "outcome": LOOKED,
        "product": found.product,
        "product_version": found.product_version,
        "told_by": found.told_by,
        "counts": found.counts,
        "jobs": [],
        "unanswered": [],
        "truncated": found.truncated,
    }
    # Beside what is here: the id and the version, 64 characters each, 12 bytes
    # of JSON at most for one of them, and duration_ms.
    room = _Room(MAX_BLOCK_BYTES - _weight(block) - 2 * 64 * 12 - 100)
    whole = True
    for name, addresses in found.jobs:
        job = {"name": name, "addresses": []}
        if whole and room.takes(job):
            whole = room.fill(job["addresses"], addresses)
        else:
            whole = False
        if not job["addresses"]:
            break
        block["jobs"].append(job)
    if whole:
        whole = room.fill(block["unanswered"], found.unanswered)
    block["truncated"] = found.truncated or not whole
    return block


class _Room:
    """What is left of the two limits."""

    def __init__(self, size):
        self._bytes = size
        self._places = MAX_ADDRESSES

    def takes(self, value):
        self._bytes -= _weight(value)
        return self._bytes >= 0

    def fill(self, sent, addresses):
        """Whether all of `addresses` fit in `sent`."""
        for address in addresses:
            if not self._places or not self.takes(address):
                return False
            self._places -= 1
            sent.append(address)
        return True


def _weight(value):
    # As the agent sends it (payload_json.encode), and what parts it from the
    # next one.
    return len(json.dumps(value)) + 2


def without_addresses(block):
    """What of data["prometheus_lookup"] may be logged."""
    return {
        name: value
        for name, value in block.items()
        if name not in ("jobs", "unanswered")
    }


def _say(block):
    """Codes and counts only: the rest holds addresses, and names."""
    if block["outcome"] == LOOKED:
        counts = ", ".join(f"{count} {what}" for what, count in block["counts"].items())
        log(f"prometheus_lookup: looked, {counts}", "info")
    else:
        log(f"prometheus_lookup: {block['outcome']}, {block['error']}", "info")
