"""Put questions to a Prometheus: what each kind of question asks, and how its
answer is read.

Nothing of when: prometheus_questions.py decides that. The connection is
node_exporter_read's: the address judged, the certificate, the sign-in, no
redirect. The JSON is read as prometheus_read does, one item at a time.

The four kinds (tests/fixtures/prometheus_questions_contract.json):

- value: one number per series, now;
- past: the numbers of the last `seconds`, one every `step`;
- names: the metrics there are;
- metric: how many series one metric has, and its labels.

ONLY GETs, to five paths of the API, behind the path of the entry.

A NUMBER THAT IS NOT THERE IS NULL, never 0: NaN, an infinity, a moment without
a sample. Two series that the labels sent back do not tell apart are refused,
never merged, and an answer over its limits is refused whole, with its count.

NOTHING HERE LOGS: what leaves is what was asked for, or a code.
"""

import json
import math
import re
import threading
import time
from collections import deque
from contextlib import suppress
from typing import Any, NamedTuple, Optional
from urllib.parse import quote

from fivenines_agent.node_exporter_read import (
    AUTH_FAILED,
    FAILED,
    HTTP_ERROR,
    INVALID_TARGET,
    TIMEOUT,
    TLS_ERROR,
    TOO_LARGE,
    Failed,
    number,
    refusal,
    send,
)
from fivenines_agent.node_exporters import opaque
from fivenines_agent.prometheus_read import (
    _WORDS,
    MAX_FRAME_BYTES,
    NOT_PROMETHEUS,
    _items,
    _Json,
    _NotPrometheus,
    _OtherType,
    _Partial,
    _pieces,
    _side_by_side,
    _Stopped,
)
from fivenines_agent.scrub import scrub_message, scrub_str

ASKED = "asked"
ANSWERED = "answered"
NOT_ASKED = "not_asked"

# Prometheus does not take the question as it is written.
BAD_QUERY = "bad_query"
# More series than the question allows.
TOO_MANY = "too_many"
# Two series with the same labels, once the others are left out.
SAME_LABELS = "same_labels"
# It took the connection, and did not answer in the time given: not a Prometheus
# that is down.
TOO_SLOW = "too_slow"
# A cluster says that some of its machines did not answer: a sum is then too low.
PARTIAL = "partial"
# Something else than a number per series: a range, a native histogram, a text.
NOT_NUMBERS = "not_numbers"
# Why a question was not asked.
INVALID_QUESTION = "invalid_question"
NO_TIME = "no_time"
NO_ANSWER = "no_answer"

# What is left to a thread to say what its last question became: its waits all end
# with the round.
_LAST_WORD = 0.5

# Questions of one source asked at once: a Prometheus runs 20 queries at a time
# for everybody.
SIDE_BY_SIDE = 4

MAX_QUERY_CHARS = 4_000
MAX_LABELS = 35
MAX_SERIES = 1_000
MIN_STEP = 15
MAX_SLOTS = 1_500
MAX_NAMES = 20_000
# And what their lines may weigh in JSON: `count` says how many there are.
MAX_NAMES_BYTES = 3 * 1024 * 1024
MAX_TEXT_CHARS = 200
# The values of one label sent back, the first ones: enough to say what it is.
SHOWN_VALUES = 20

# What one answer may weigh, by kind.
MAX_VALUE_BYTES = 1024 * 1024
MAX_PAST_BYTES = 8 * 1024 * 1024
MAX_LIST_BYTES = 16 * 1024 * 1024
MAX_ERROR_BYTES = 64 * 1024
# The labels and the numbers of one answer, all its series together: each is a
# place in memory, even one that the Prometheus left empty.
MAX_CELLS = 300_000
# What the answers of one round may weigh in JSON, the first ones to come.
MAX_ROUND_BYTES = 4 * 1024 * 1024

# The names of the last hour: a metric that is gone is not one to choose.
_RECENT = 3600

# The machines a Prometheus names in its messages, their port with them.
_ADDRESS = re.compile(
    r"(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?"
    r"|\[?(?<![\w:.])(?=[0-9A-Fa-f:.]*::|(?:[0-9A-Fa-f]{1,4}:){7})[0-9A-Fa-f:.]+"
    r"(?:\](?::\d+)?)?"
    r"|(?<![\w.-])(?=[\w.-]*[A-Za-z])[\w.-]+:\d{1,5}\b"
)
# What a VictoriaMetrics says of a query that it stopped, under the status of a
# query that it cannot read.
_STOPPED = re.compile(r"(?:^|: )(?:request )?timeout (?:reached|exceeded)")
_LABEL = re.compile(r"[a-zA-Z_][a-zA-Z0-9_]{0,199}")
_NAME = "__name__"
# What the family of a histogram, a summary or a counter adds to its name.
_SUFFIXES = ("_bucket", "_sum", "_count", "_total")


# How far behind the present a VictoriaMetrics answers, unless it was told otherwise.
_USUAL_LAG = 30
# This machine's clock can move by 16 ms at a time.
_TICK = 0.02


class Question(NamedTuple):
    """One question of an entry, judged."""

    id: str
    kind: str
    query: str = ""
    # The only labels sent back, None for all of them.
    labels: Optional[tuple] = None
    # The most series, or names, it may answer.
    most: int = 0
    step: int = 0
    slots: int = 0


class _Wrong(Exception):
    """The question has no answer: why, in the payload's words. `lost`: nothing
    there took the connection, or the sign-in, so nothing else is asked."""

    def __init__(self, error, lost=False, **more):
        super().__init__(error)
        self.answer = {"outcome": FAILED, "error": error, **more}
        self.lost = lost


def question(asked):
    """The Question the config describes, or None when it cannot be asked."""
    if not isinstance(asked, dict) or not opaque(asked.get("id")):
        return None
    kind, query, most = asked.get("kind"), asked.get("query"), asked.get("most")
    one = Question(asked["id"], kind)
    if kind == "names":
        # What the names hold, "" for all of them.
        query = query or ""
        if not _text(query, 0) or not _whole(most, 1, MAX_NAMES):
            return None
        return one._replace(query=query, most=most)
    if not _text(query, 1):
        return None
    one = one._replace(query=query)
    if kind == "metric":
        return one
    labels = asked.get("labels")
    if labels is not None:
        if not isinstance(labels, list) or len(labels) > MAX_LABELS:
            return None
        if not all(isinstance(name, str) and name for name in labels):
            return None
        labels = tuple(dict.fromkeys(labels))
    if not _whole(most, 1, MAX_SERIES):
        return None
    one = one._replace(labels=labels, most=most)
    if kind == "value":
        return one
    step, seconds = asked.get("step"), asked.get("seconds")
    if (
        kind != "past"
        or not _whole(step, MIN_STEP, math.inf)
        or not _whole(seconds, step, step * MAX_SLOTS)
        or seconds // step * most > MAX_CELLS
    ):
        return None
    return one._replace(step=step, slots=seconds // step)


def _whole(value, low, high):
    return isinstance(value, int) and number(value, low, high)


def _text(value, least):
    if not isinstance(value, str) or not least <= len(value) <= MAX_QUERY_CHARS:
        return False
    try:
        # A half of a pair, which JSON can say, has no place in an address.
        value.encode()
    except UnicodeEncodeError:
        return False
    return True


# --- A round ------------------------------------------------------------------


def ask(reader, target, address, questions, seconds):
    """Put `questions` to `target` at `address`: what the payload says of them,
    in their order, by `seconds` at the latest. Some may have no time left.

    An outcome of its own when nothing there answers as a Prometheus: `failed`,
    with the reason of the first question."""
    # Again: a name can resolve to an address that is refused.
    if refusal(address) is not None:
        return {"outcome": NOT_ASKED, "error": INVALID_TARGET}
    asked_of = _Round(reader, target, address, seconds)
    waiting = deque(questions)
    answers = {}
    lost = threading.Event()

    def work():
        while time.monotonic() < asked_of.deadline and not lost.is_set():
            try:
                one = waiting.popleft()
            except IndexError:
                return None
            try:
                answers[one.id] = asked_of.kept(
                    *_KINDS[one.kind](_Source(asked_of), one)
                )
            except _Wrong as e:
                answers[one.id] = (e.answer, None)
                if e.lost:
                    lost.set()
        return None

    works = [_kept(work)] * SIDE_BY_SIDE
    broken = _side_by_side(works, asked_of.deadline + _LAST_WORD)
    for error in broken:
        if error is not None:
            # This machine's trouble.
            raise error
    # A copy: a thread can still be reading what came at the very end.
    answers = dict(answers)
    ended = time.monotonic()
    asked = {one.id for one in questions} - {one.id for one in waiting}
    said = []
    for one in questions:
        answer, moment = answers.get(one.id, (None, None))
        if answer is None:
            answer = {"outcome": FAILED, "error": TOO_SLOW}
            if one.id not in asked:
                why = NO_ANSWER if lost.is_set() else NO_TIME
                answer = {"outcome": NOT_ASKED, "error": why}
        elif moment is not None:
            answer = {**answer, "age_ms": round((ended - moment) * 1000)}
        said.append({"id": one.id, **answer})
    return _of_the_source(said)


def _kept(work):
    """`work`, whose exception is what it returns."""

    def run():
        try:
            return work()
        except Exception as e:
            return e

    return run


# What is said of the Prometheus itself, when no question of the round had
# another answer.
_OF_THE_SOURCE = frozenset(
    (*_WORDS.values(), TIMEOUT, TLS_ERROR, AUTH_FAILED, HTTP_ERROR)
)


def _of_the_source(said):
    failures = [one for one in said if one["outcome"] == FAILED]
    if failures and all(
        one["outcome"] == NOT_ASKED or one.get("error") in _OF_THE_SOURCE
        for one in said
    ):
        return {name: value for name, value in failures[0].items() if name != "id"}
    return {"outcome": ASKED, "answers": said}


class _Round:
    """What the questions of one round share."""

    def __init__(self, reader, target, address, seconds):
        self.reader = reader
        self.target = target
        self.address = address
        # What one question has.
        self.patience = min(target.timeout, seconds)
        self.deadline = time.monotonic() + seconds
        # Something there took a connection.
        self.reached = False
        # Held while its clock is asked.
        self.time = threading.Lock()
        self.clock = None
        # Why nothing else is asked there, once that is known.
        self.lost = None
        # How far behind the present it answers, in seconds.
        self.lag = 0
        self._room = MAX_ROUND_BYTES
        self._weighing = threading.Lock()

    def kept(self, answer, moment):
        """What the payload says of a question, and the moment it is true of."""
        weighs = weight(answer)
        with self._weighing:
            if weighs > self._room:
                raise _Wrong(TOO_LARGE)
            self._room -= weighs
        return answer, moment


class _Source:
    """The Prometheus of a round, for one question: all its requests end in the
    time that one question has."""

    def __init__(self, of_the_round):
        self._round = of_the_round
        self._target = of_the_round.target
        self._before = self._target.path.rstrip("/")
        now = time.monotonic()
        self._deadline = min(of_the_round.deadline, now + of_the_round.patience)
        # The round ends before this question had its time.
        self._cut_short = self._deadline - now < 0.9 * of_the_round.patience

    def get(self, path, read, most, **parameters):
        """What `read(response, deadline)` makes of the answer at `path`."""
        asked = "&".join(f"{quote(n)}={quote(v)}" for n, v in parameters.items())
        path = f"{self._before}/api/v1/{path}" + (f"?{asked}" if asked else "")
        deadline = self._deadline
        connected = False

        def ask_there(sock):
            nonlocal connected
            connected = self._round.reached = True
            response = send(sock, self._target, path)
            try:
                if response.status != 200:
                    raise _refused(response, deadline)
                return read(response, deadline)
            finally:
                response.close()

        try:
            return self._round.reader.ask(
                self._target,
                self._round.address,
                deadline,
                ask_there,
                most + MAX_FRAME_BYTES,
            )
        except _NotPrometheus:
            raise _Wrong(NOT_PROMETHEUS) from None
        except _Partial:
            raise _Wrong(PARTIAL) from None
        except _OtherType:
            raise _Wrong(NOT_NUMBERS) from None
        except _Stopped as e:
            raise _Wrong(e.error) from None
        except Failed as e:
            more = {}
            if e.error == TLS_ERROR:
                shown = e.presented
                more["presented_fingerprint"] = (
                    None if shown is None else shown.replace(":", "").lower()
                )
            word = _WORDS.get(e.error, e.error)
            if word == TIMEOUT:
                raise self._out_of_time() from None
            raise _Wrong(word, lost=not connected, **more) from None

    def _left(self):
        return self._deadline - time.monotonic()

    def _out_of_time(self):
        """The question had its time, or the round had none left, or nothing is
        there to answer."""
        if not self._round.reached:
            return _Wrong(TIMEOUT, lost=True)
        if self._cut_short:
            return _Wrong(NO_TIME, outcome=NOT_ASKED)
        return _Wrong(TOO_SLOW)

    def query(self, query, rows, **more):
        """Fill `rows` with what `query` answers now, `lag` seconds ago."""

        def read(response, deadline):
            items = _whole_items(
                response, deadline, MAX_VALUE_BYTES, "result", ("vector", "scalar")
            )
            _read_values(items, rows)

        return self.get(
            "query",
            read,
            MAX_VALUE_BYTES,
            query=query,
            timeout=self._patience(),
            **more,
        )

    def _patience(self):
        # Theirs, so that a query nobody waits for any more stops there too. A
        # Prometheus takes whole numbers alone.
        return f"{max(round(self._left() * 1000), 1)}ms"

    def query_range(self, one, start, rows):
        def read(response, deadline):
            for item in _whole_items(
                response, deadline, MAX_PAST_BYTES, "result", ("matrix",)
            ):
                rows.add(item, lambda item: _slots(item, start, one))

        self.get(
            "query_range",
            read,
            MAX_PAST_BYTES,
            query=one.query,
            start=str(start),
            end=str(start + (one.slots - 1) * one.step),
            step=str(one.step),
            timeout=self._patience(),
        )

    def count(self, query):
        """How many series `query` has now."""
        # On a line of its own: a comment can end the query.
        return self._one(f"count(\n{query}\n)", 0)

    def _one(self, query, none, **more):
        """The number that `query` answers, `none` without any series."""
        rows = _Rows((), 1)
        self.query(query, rows, **more)
        return rows.whole()["rows"][0][-1] if rows.count else none

    def clock(self):
        """(the time it answers for, in seconds since 1970, and the moment of ours
        that was): its points are dated by its clock, which is not this machine's.

        A VictoriaMetrics answers for 30 seconds ago, time() included, so that the
        last samples are all there. `nocache` has it say the time it is, without
        what is under a second.

        Nobody waits for a connection that another question could not have, and a
        sign-in that is refused here is tried once a round."""
        if not self._round.time.acquire(timeout=max(self._left(), 0)):
            raise self._out_of_time()
        try:
            if self._round.lost is not None:
                raise self._round.lost
            if self._round.clock is None:
                began = time.monotonic()
                asked_for = self._one("time()", None)
                now = self._one("time()", None, nocache="1")
                if asked_for is None or now is None:
                    raise _Wrong(NOT_PROMETHEUS)
                self._round.lag = _lag(now - asked_for, time.monotonic() - began)
                self._round.clock = asked_for, began - self._round.lag
            return self._round.clock
        except _Wrong as e:
            e.lost = e.lost or e.answer["error"] == AUTH_FAILED
            if e.lost:
                self._round.lost = e
            raise
        finally:
            self._round.time.release()

    def now(self):
        """The moment that a number asked for now is true of."""
        self.clock()
        return time.monotonic() - self._round.lag

    def recent(self):
        """The bounds of a list: the last hour."""
        now = math.ceil(self.clock()[0])
        return {"start": str(now - _RECENT), "end": str(now)}


def _lag(ahead, passed):
    """How far behind the present it answers, when the time it is there was `ahead`
    of the one it answers for, less than a second under the true one, and no more
    than `passed` went by between the two, to the tick of our clock."""
    least = ahead - passed - _TICK
    if least <= 0:
        return 0
    # The answers can take seconds to come: what is usual is right to the second.
    return _USUAL_LAG if least <= _USUAL_LAG < ahead + 1 else math.ceil(least)


def _whole_items(response, deadline, most, name, types=None):
    return _items(response, deadline, most, name, in_part=False, types=types)


def _refused(response, deadline):
    """The _Wrong that another status than 200 says."""
    status = response.status
    if status in (401, 403):
        return _Wrong(AUTH_FAILED, http_status=status)
    said = {}
    # Whatever is not the JSON of an error of the API says nothing more.
    with suppress(_NotPrometheus, _Stopped):
        said = _Json(_pieces(response, MAX_ERROR_BYTES), True, deadline).value()
    if isinstance(said, dict) and said.get("status") == "error":
        words = said.get("error")
        words = words if isinstance(words, str) else ""
        if said.get("errorType") == "timeout" or (
            status == 422 and _STOPPED.search(words)
        ):
            return _Wrong(TOO_SLOW)
        if status in (400, 422):
            # A whole address can hold a password: the words around it stay here.
            message = (
                "" if "://" in words else scrub_message(_ADDRESS.sub("...", words))
            )
            return _Wrong(BAD_QUERY, message=message or None)
    if status == 404:
        return _Wrong(NOT_PROMETHEUS, http_status=status)
    return _Wrong(HTTP_ERROR, http_status=status)


# --- Numbers --------------------------------------------------------------------


class _Rows:
    """The series of an answer: the labels to send back, then the number, or the
    list of numbers."""

    def __init__(self, labels, most):
        self.count = 0
        self._labels = labels
        self._most = most
        self._held = []

    def add(self, item, numbers):
        """Any past the most is counted, not kept."""
        labels = item.get("metric") if isinstance(item, dict) else None
        if not isinstance(labels, dict):
            raise _NotPrometheus
        self.count += 1
        if self.count <= self._most:
            self.hold(labels, numbers(item))

    def hold(self, labels, numbers):
        kept = {
            name: scrub_str(value, len(str(value)))
            for name, value in labels.items()
            if (name != _NAME if self._labels is None else name in self._labels)
        }
        self._held.append((kept, numbers))

    def whole(self):
        names = self._labels
        if names is None:
            names = sorted({name for labels, _numbers in self._held for name in labels})
        if len(names) * len(self._held) > MAX_CELLS:
            raise _Wrong(TOO_LARGE)
        rows = [
            [*(labels.get(name, "") for name in names), numbers]
            for labels, numbers in self._held
        ]
        if len({tuple(row[:-1]) for row in rows}) < len(rows):
            raise _Wrong(SAME_LABELS)
        return {"labels": [scrub_str(name) for name in names], "rows": rows}


def _counted(one, fill, count):
    """The rows that `fill` reads, unless they are too many: said with how many
    there are, `count()` when the answer was cut by its own weight."""
    rows = _Rows(one.labels, one.most)
    series = None
    try:
        fill(rows)
        series = rows.count
    except _Wrong as e:
        if e.answer["error"] != TOO_LARGE or rows.count <= one.most:
            raise
    if rows.count <= one.most:
        return rows.whole()
    if series is None:
        # Without a number, that is what is said of it: too many.
        with suppress(_Wrong):
            series = count()
        if series is not None and series <= rows.count:
            # Of another moment than the answer: more than that were read.
            series = None
    raise _Wrong(TOO_MANY, series=series)


def _read_values(items, rows):
    for item in items:
        if isinstance(item, float):
            # Not a series: the two halves of a scalar.
            text = next(items, None)
            rows.count += 1
            rows.hold({}, _number(text))
        else:
            rows.add(item, _now)


def _now(item):
    pair = item.get("value")
    if pair is None:
        # `values` of a range, `histogram` of a native one.
        raise _Wrong(NOT_NUMBERS)
    if not isinstance(pair, list) or len(pair) != 2:
        raise _NotPrometheus
    return _number(pair[1])


def _slots(item, start, one):
    """A number for each moment of `one`, None where there is no sample."""
    pairs = item.get("values")
    if pairs is None or "histograms" in item:
        # A native histogram, at some of its moments at least.
        raise _Wrong(NOT_NUMBERS)
    slots: list = [None] * one.slots
    try:
        for moment, text in pairs:
            at = round((moment - start) / one.step)
            if abs(start + at * one.step - moment) > 0.001:
                # Not at a moment that was asked for.
                raise _NotPrometheus
            if 0 <= at < one.slots:
                slots[at] = _number(text)
    except (TypeError, ValueError, OverflowError):
        raise _NotPrometheus from None
    return slots


def _number(text):
    """The number that Prometheus writes in a string, None when JSON has no
    word for it."""
    if not isinstance(text, str):
        raise _NotPrometheus
    try:
        value = float(text)
    except ValueError:
        raise _Wrong(NOT_NUMBERS) from None
    if not math.isfinite(value):
        return None
    return int(value) if value.is_integer() and abs(value) < 1e15 else value


def _value(source, one):
    moment = source.now()
    found = _counted(
        one,
        lambda rows: source.query(one.query, rows),
        lambda: source.count(one.query),
    )
    return {"outcome": ANSWERED, **found}, moment


def _past(source, one):
    now, then = source.clock()
    # On the multiples of the step, where VictoriaMetrics puts them anyway.
    end = math.floor(now / one.step) * one.step
    start = end - (one.slots - 1) * one.step
    # Those of now are not those of then: nobody counts them.
    found = _counted(
        one, lambda rows: source.query_range(one, start, rows), lambda: None
    )
    answer = {"outcome": ANSWERED, "step": one.step, "slots": one.slots, **found}
    # The moment of the last slot.
    return answer, then - (now - end)


# --- What there is ----------------------------------------------------------------


def _strings(response, deadline):
    for item in _whole_items(response, deadline, MAX_LIST_BYTES, None):
        if not isinstance(item, str):
            raise _NotPrometheus
        yield item


def _names(source, one):
    """The metrics whose name holds the question's text, and what each is."""
    wanted = one.query.lower()

    def read(response, deadline):
        return [name for name in _strings(response, deadline) if wanted in name.lower()]

    bounds = source.recent()
    path = f"label/{_NAME}/values"
    names = sorted(source.get(path, read, MAX_LIST_BYTES, **bounds))
    kept = names[: one.most]
    families = _families(source, {base for name in kept for base in _bases(name)})
    rows: list = []
    room = MAX_NAMES_BYTES
    for name in kept:
        known = [families[base] for base in _bases(name) if base in families]
        row = [scrub_str(name), *(known[0] if known else (None, None, None))]
        room -= weight(row)
        if room < 0:
            break
        rows.append(row)
    return {
        "outcome": ANSWERED,
        "columns": ["name", "type", "unit", "help"],
        "rows": rows,
        "count": len(names),
    }, None


def _bases(name):
    """The names its family may go by, its own first."""
    yield name
    for suffix in _SUFFIXES:
        if name.endswith(suffix):
            yield name[: -len(suffix)]


def _families(source, names):
    """{name: (type, unit, help)}, as much of it as the Prometheus says: not all
    do, and a metric without a word is one to choose all the same."""
    found = {}

    def read(response, deadline):
        for item in _members(response, deadline):
            name, said = item
            if name not in names or not isinstance(said, list) or not said:
                continue
            first = said[0]
            if isinstance(first, dict):
                texts = (first.get(what) for what in ("type", "unit", "help"))
                found[name] = tuple(
                    scrub_str(text, MAX_TEXT_CHARS) or None for text in texts
                )

    try:
        source.get("metadata", read, MAX_LIST_BYTES)
    except _Wrong:
        pass
    return found


def _members(response, deadline) -> Any:
    """The name and the value of each member of `data`, an object."""
    text = _Json(_pieces(response, MAX_LIST_BYTES), True, deadline)
    for member in text.members():
        if member == "data":
            for name in text.members():
                yield name, text.value()
        else:
            text.skip()


def _metric(source, one):
    """How many series, and for each label how many values, the first ones."""
    moment = source.now()
    series = source.count(one.query)
    bounds = {"match[]": one.query, **source.recent()}
    names, count = source.get(
        "labels", _first(MAX_LABELS, _NAME), MAX_LIST_BYTES, **bounds
    )
    labels = []
    for name in names:
        if _LABEL.fullmatch(name) is None:
            # Its name cannot stand in a path as it is.
            labels.append([scrub_str(name), None, []])
            continue
        path = f"label/{name}/values"
        shown, many = source.get(path, _first(SHOWN_VALUES), MAX_LIST_BYTES, **bounds)
        shown = [scrub_str(value, MAX_TEXT_CHARS) for value in shown]
        labels.append([name, many, shown])
    return {
        "outcome": ANSWERED,
        "series": series,
        "columns": ["label", "values", "first"],
        "rows": labels,
        "count": count,
    }, moment


def _first(most, but=None):
    """Reads a list: the `most` first ones, and how many there are, `but` left
    out."""

    def read(response, deadline):
        kept = []
        count = 0
        for text in _strings(response, deadline):
            if text == but:
                continue
            count += 1
            if count <= most:
                kept.append(text)
        return kept, count

    return read


_KINDS = {"value": _value, "past": _past, "names": _names, "metric": _metric}


def weight(value):
    """What it takes in the payload (payload_json.encode)."""
    return len(json.dumps(value)) + 2
