"""The questions the server asks of a customer's Prometheus, through this agent.

The server's config carries a top-level list, config["prometheus_questions"],
one entry per Prometheus; the payload answers with data["prometheus_answers"],
one entry per round of questions that ended. The contract is replayed from
tests/fixtures/prometheus_questions_contract.json. What each question asks and
how it is read: prometheus_ask.py.

PrometheusQuestions decides when, on two CheckSchedulers, each with threads of
its own:

- live: an entry with an `interval`, a round of all its questions at each turn;
- once: an entry marked `once`, a round once per id and version. A person waits
  for its answer, so it leaves again when a payload that carried it was lost.

A LIVE ROUND THAT IS LOST IS A GAP, never kept to be sent again: one round of an
entry waits for a payload, the next one takes its place.

A round has an end of its own. The questions it had no time for are asked first
at the next one.
"""

import functools
import math
from typing import NamedTuple

from fivenines_agent.carried_answer import CarriedAnswer
from fivenines_agent.check_scheduler import (
    DNS_FAILED,
    OVER_BUDGET,
    Check,
    CheckScheduler,
)
from fivenines_agent.debug import log
from fivenines_agent.node_exporter_read import (
    FAILED,
    INVALID_TARGET,
    Reader,
    endpoint,
    number,
)
from fivenines_agent.node_exporters import (
    OVER_LIMIT,
    QUEUE_STOP,
    SWITCHED_OFF,
    allowed,
    opaque,
    without_values,
)
from fivenines_agent.prometheus_ask import (
    ASKED,
    INVALID_QUESTION,
    NO_TIME,
    NOT_ASKED,
    ask,
    question,
    weight,
)
from fivenines_agent.scrub import log_safe
from fivenines_agent.uptime_checks import HARVEST_DEADLINE

# The Prometheus asked at each turn, and those asked once, the first ones: the
# rest is over_limit.
MAX_LIVE = 20
MAX_ONCE = 10
MAX_ENTRIES = 100
MAX_QUESTIONS = 100
MIN_INTERVAL = 30
MAX_INTERVAL = 3600
DEFAULT_INTERVAL = 60

# Rounds at the same time. Each has prometheus_ask's four threads.
_LIVE_THREADS = 5
_ONCE_THREADS = 3
_LOOKUPS = 5
# How long a round may last. A live one ends before the next is due.
MAX_ROUND = 50
_PART_OF_INTERVAL = 0.8

# What a payload takes of the rounds, in JSON, twice prometheus_ask's
# MAX_ROUND_BYTES, and what of the live ones waits for a payload. Beside them, the
# answers to the entries asked once.
MAX_BLOCK_BYTES = 8 * 1024 * 1024
MAX_WAITING_BYTES = 16 * 1024 * 1024

# The tick waits for the live rounds while they are all this fast: their numbers
# are then in the payload of their own minute.
PROMPT = 2


class _Ended(NamedTuple):
    """A round that waits for its payload."""

    at: float
    block: dict
    # In JSON, worked out once, by the thread of the round.
    weighs: int


class PrometheusQuestions:
    def __init__(self):
        self._reader = Reader()
        self._live = CheckScheduler(_LIVE_THREADS, _LOOKUPS)
        self._once = CheckScheduler(_ONCE_THREADS, _LOOKUPS)
        # id -> version of the entries of the config, by lane.
        self._held = {False: {}, True: {}}
        # Of a live entry: how long its last round lasted, and the question its
        # next one begins with.
        self._lasted = {}
        self._next = {}
        # The _Ended live round that waits for a payload, by entry, and the
        # CarriedAnswer of one, for an entry asked once.
        self._waiting = {}
        self._answers = {}
        # The answers in the last results().
        self._leaving = []
        self._last_problems = None
        self._said = {}

    @without_values
    def begin(self, entries, tick_started):
        """Start the rounds that are due. `entries` is the config's."""
        for answer in self._answers.values():
            answer.seen(entries)
        # What ended since the last tick says how long a round lasts, and where
        # the next one begins.
        self._take(0, lambda: False)
        checks = self._read(entries)
        for once, lane in ((False, self._live), (True, self._once)):
            held = {check.id: check.version for check in checks[once]}
            self._drop_all_but(once, held)
            lane.begin(checks[once], tick_started)

    def _drop_all_but(self, once, held):
        gone = [
            entry
            for entry, version in self._held[once].items()
            if held.get(entry) != version
        ]
        self._held[once] = held
        kept = (self._answers,) if once else (self._waiting, self._lasted, self._next)
        for entry in gone:
            for one in kept:
                one.pop(entry, None)
            self._said.pop(entry, None)

    def forget(self):
        """The config asks nothing: nothing is kept."""
        self._drop_all_but(False, {})
        self._drop_all_but(True, {})
        self._last_problems = None
        self._live.forget()
        self._once.forget()

    @without_values
    def results(self, tick_started, report_interval, stopped, queued=0):
        """data["prometheus_answers"]: what ended and did not leave yet, as much
        as a payload may hold. Nothing while the payloads that wait to be sent
        weigh too much, `queued` bytes. The payload it goes in calls carry()."""
        prompt = all(lasted <= PROMPT for lasted in self._lasted.values())
        wait = min(HARVEST_DEADLINE, report_interval / 2) if prompt else 0
        self._take(tick_started + wait, stopped)
        self._leaving = []
        if queued > QUEUE_STOP:
            return []
        sent = []
        room = MAX_BLOCK_BYTES

        def fits(one):
            nonlocal room
            if one.weighs > room:
                return False
            room -= one.weighs
            offset = round((one.at - tick_started) * 1000)
            sent.append({**one.block, "offset_ms": offset})
            return True

        for answer in self._answers.values():
            if answer.block and answer.ready() and fits(answer.block):
                self._leaving.append(answer)
        # The one whose round left longest ago is first.
        for entry, one in list(self._waiting.items()):
            if fits(one):
                del self._waiting[entry]
        return sent

    def carry(self):
        """The payload that holds the last results() is about to be queued.
        Returns what to call once it was sent, or given up."""
        settled = [answer.carry() for answer in self._leaving]

        def all_settled(taken):
            for one in settled:
                one(taken)

        return all_settled

    # The config.

    def _read(self, entries):
        """{once: [Check]}, the entries that cannot be asked refused."""
        checks = {False: [], True: []}
        seen = set()
        switched_off = not allowed()
        for entry in entries[:MAX_ENTRIES]:
            if (
                not isinstance(entry, dict)
                or not opaque(entry.get("id"))
                or not opaque(entry.get("version"))
                or entry["id"] in seen
            ):
                continue
            seen.add(entry["id"])
            once = entry.get("once") is True
            refused = None
            if switched_off:
                refused = SWITCHED_OFF
            elif len(checks[once]) >= (MAX_ONCE if once else MAX_LIVE):
                refused = OVER_LIMIT
            checks[once].append(self._check(entry, once, refused))
        refusals = [
            check.refused for lane in checks.values() for check in lane if check.refused
        ]
        self._report_problems(len(entries), len(entries) - len(seen), refusals)
        return checks

    def _check(self, entry, once, refused):
        interval = entry.get("interval")
        usable = once or number(interval, MIN_INTERVAL, MAX_INTERVAL)
        check = Check(
            id=entry["id"],
            version=entry["version"],
            # One turn, the first, for the ones asked once.
            interval=math.inf if once else interval if usable else DEFAULT_INTERVAL,
            refused=refused,
        )
        if refused is not None:
            return check
        what = endpoint(entry, "application/json") if usable else None
        if what is None or "?" in what.path or "#" in what.path:
            return check._replace(refused=INVALID_TARGET)
        questions, refusals = _questions(
            entry.get("questions"), self._next.get(check.id)
        )
        if not questions:
            return check._replace(refused=INVALID_QUESTION)
        seconds = MAX_ROUND
        if not once:
            seconds = min(seconds, interval * _PART_OF_INTERVAL)
        run = functools.partial(self._round, what, questions, refusals, seconds)
        return check._replace(host=what.host, run=run)

    def _round(self, target, questions, refusals, seconds, address):
        found = ask(self._reader, target, address, questions, seconds)
        if found["outcome"] == ASKED:
            found["answers"] += refusals
        return found, weight(found)

    def _report_problems(self, total, dropped, refusals):
        """Counts only, once per change: an entry holds an address and a
        password."""
        counts = {word: refusals.count(word) for word in sorted(set(refusals))}
        problems = total, dropped, counts
        if problems == self._last_problems:
            return
        self._last_problems = problems
        if dropped or counts:
            said = "".join(f", {count} {word}" for word, count in counts.items())
            log(
                f"prometheus_questions: of {total} entries, {dropped} dropped (no "
                f"usable id or version, sent twice, or past the {MAX_ENTRIES}th)"
                f"{said}",
                "warn" if counts.keys() == {SWITCHED_OFF} else "error",
            )

    # What ended.

    def _take(self, until, stopped):
        """Keep what ended, waiting for the live rounds alone."""
        for once, lane, end in (
            (False, self._live, until),
            (True, self._once, 0),
        ):
            for one in lane.finished(end, stopped):
                if self._held[once].get(one.check.id) == one.check.version:
                    self._keep(one, once)
        waits = sum(one.weighs for one in self._waiting.values())
        while waits > MAX_WAITING_BYTES:
            # A gap, for the one that waits since the longest.
            waits -= self._waiting.pop(next(iter(self._waiting))).weighs

    def _keep(self, finished, once):
        entry = finished.check.id
        found, weighs = finished.result or ({}, 0)
        if finished.error is not None:
            # A name that does not resolve is its doing, the rest not.
            its_doing = finished.error == DNS_FAILED
            found = {
                "outcome": FAILED if its_doing else NOT_ASKED,
                "error": finished.error,
            }
        lasted = finished.ended - finished.started
        self._say(entry, found)
        block = {
            "id": entry,
            "version": finished.check.version,
            "duration_ms": round(lasted * 1000),
            **found,
        }
        # Beside what was found: the rest of the block, some hundred characters
        # of 12 bytes at most.
        one = _Ended(finished.ended, block, weighs + 2_000)
        if once:
            self._answers[entry] = CarriedAnswer(one)
            return
        self._waiting[entry] = one
        # One that still runs at its next turn is not a fast one.
        self._lasted[entry] = math.inf if finished.error == OVER_BUDGET else lasted
        late = [one["id"] for one in found.get("answers", ()) if _late(one)]
        self._next[entry] = late[0] if late else None

    def _say(self, entry, found):
        """Codes alone, when they change: never an address, nor a question."""
        said = found["outcome"], found.get("error")
        if self._said.get(entry) != said:
            self._said[entry] = said
            words = ", ".join(word for word in said if word)
            log(f"prometheus_questions: {log_safe(entry)}: {words}", "info")


def _late(answer):
    return answer.get("error") == NO_TIME


def _questions(asked, first):
    """The questions of an entry, the one of id `first` first, and what is said of
    those that are not asked. One without an id is not answered."""
    questions, refusals = [], []
    seen = set()
    for one in asked if isinstance(asked, list) else ():
        name = one.get("id") if isinstance(one, dict) else None
        if not opaque(name) or name in seen:
            continue
        if len(seen) == 2 * MAX_QUESTIONS:
            break
        seen.add(name)
        judged = question(one)
        why = INVALID_QUESTION if judged is None else OVER_LIMIT
        if judged is None or len(questions) == MAX_QUESTIONS:
            refusals.append({"id": name, "outcome": NOT_ASKED, "error": why})
        else:
            questions.append(judged)
    names = [one.id for one in questions]
    at = names.index(first) if first in names else 0
    return questions[at:] + questions[:at], refusals


def without_answers(entries):
    """What of data["prometheus_answers"] may be logged: the rest is a
    customer's figures, and their names."""
    return [
        {
            name: len(value) if name == "answers" else value
            for name, value in entry.items()
        }
        for entry in entries
    ]
