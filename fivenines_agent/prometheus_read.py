"""Ask a Prometheus which node_exporters it reads: its list of targets, then
what tells a node_exporter from the rest, or the code that says why not.

What is asked and how it is read, nothing of when: prometheus_lookup.py decides
that. The contract is docs/designs/node-exporter.md in the server repo. The
connection is node_exporter_read's: the address judged, the certificate, the
sign-in, one deadline, no redirect.

The list comes first, alone. Then five questions side by side: two queries, two
of the metadata, and /metrics, which only names the product.

ONE ITEM AT A TIME: a list of 5,000 targets is some 40 MB, most of it labels
nobody asked for, and a page parsed whole takes many times its size. _Json gives
the items of an array one by one, and what is kept of a target is its address, its
job, whether it answers, and a digest of its labels.

NOTHING HERE LOGS, and what leaves is a code, a count, an address or a job's
name: a target can hold a password in every one of its texts. See address_of
and _name.
"""

import codecs
import functools
import hashlib
import http.client
import json
import re
import ssl
import threading
import time
from collections import Counter
from itertools import chain
from typing import Any, NamedTuple, Optional

from fivenines_agent.check_address import ip_literal
from fivenines_agent.exposition import iter_samples
from fivenines_agent.node_exporter_read import (
    AUTH_FAILED,
    FAILED,
    HTTP_ERROR,
    NOT_NODE_EXPORTER,
    REFUSED,
    TIMEOUT,
    TLS_ERROR,
    TOO_LARGE,
    Failed,
    end_unread,
    send,
)

LOOKED = "looked"
LIST_CLOSED = "list_closed"
NOT_PROMETHEUS = "not_prometheus"

QUERY = "query"
METADATA = "metadata"

MAX_LIST_BYTES = 64 * 1024 * 1024
MAX_ANSWER_BYTES = 16 * 1024 * 1024
# Beside a body: its headers, and what frames its chunks.
MAX_FRAME_BYTES = 2 * 1024 * 1024
# A real target weighs 600 bytes or more, so the list holds about that many;
# tiny ones would hold ten times more in memory.
MAX_TARGETS = 100_000
# One item, in characters: 20 bytes of memory each, for the worst ones. All the
# annotations of a Kubernetes object are 256 kB at most.
MAX_ITEM = 2 * 1024 * 1024
MAX_NAME_CHARS = 200
_PIECE = 64 * 1024

NODE_EXPORTER_PORT = 9100
# An hour: a plain query sees 5 minutes, and some servers are read less often.
_METRICS = ("node_uname_info", "node_exporter_build_info")
_QUERIES = tuple(
    f"/api/v1/query?query=last_over_time%28{metric}%5B1h%5D%29" for metric in _METRICS
)
_METADATA = tuple(f"/api/v1/targets/metadata?metric={metric}" for metric in _METRICS)
_LIST = "/api/v1/targets?state=active"

_STATUS = {401: AUTH_FAILED, 403: LIST_CLOSED, 404: NOT_PROMETHEUS}
# The words of node_exporter_read that are said otherwise of a Prometheus: a
# connection cut before an answer, and bytes that are no HTTP.
_WORDS = {HTTP_ERROR: REFUSED, NOT_NODE_EXPORTER: NOT_PROMETHEUS}

_BLANKS = re.compile(r"[ \t\r\n]*")
# What `warnings` says that is not of a store that did not answer: a remark on the
# query. NOT HERE: "3 more warning annotations omitted". A Prometheus sends ten,
# whichever they are, and counts the others: a store that did not answer may be one
# of those.
_REMARK = re.compile(r"PromQL (?:info|warning)\b")
# And, beside a list alone, the words a Prometheus has when it reads a remote store,
# which is asked for no list: that one is of its own store. Beside figures they would
# be of a store that was asked.
_NO_LIST_THERE = "not implemented"
# WHAT LEAVES IS MADE OF SIGNS ON A LIST, never of all but a few: a password can
# be in any text, written in more ways than one thinks of. In a page, no '/'
# follows a ':', so it holds no address.
_URL = re.compile(
    r"(https?)://"
    # A user and a password, dropped.
    r"(?:[^/?#@]*@)?"
    r"(?:\[([0-9A-Fa-f:.]+)\]|([A-Za-z0-9._-]{1,253}))"
    r"(?::([0-9]{1,5}))?"
    r"(/(?:[A-Za-z0-9._~!$'()*+,/-]|:(?!/)){0,1023})?"
    # A query and a fragment, dropped. A password with a '?' or a '#' ends there,
    # and its machine with it: no '@', however it is written.
    r"(?:[?#](?:(?![%@])[!-~]|%(?!25|40)[0-9A-Fa-f]{2})*)?"
)
# A job's name: letters of any language, digits, '_' and these.
_NAME = re.compile(r"[\w .,+*()\[\]/-]+")
_VERSION = re.compile(r"[0-9A-Za-z.+~_-]{1,64}")


class NoList(Exception):
    """The list was not read: why, in the payload's words."""

    def __init__(self, error, status=None, presented=None):
        super().__init__(error)
        self.answer = {"outcome": FAILED, "error": error}
        if status is not None:
            self.answer["http_status"] = status
        if error == TLS_ERROR:
            self.answer["presented_fingerprint"] = (
                None if presented is None else presented.replace(":", "").lower()
            )


class _NotPrometheus(Exception):
    """Not the JSON that Prometheus answers."""


class _Partial(Exception):
    """Its own word: a part of what it holds did not answer."""


class _OtherType(Exception):
    """Its own word: the array holds something else than what was asked for."""


class _Stopped(Exception):
    """The body was not read to its end: REFUSED, the connection broke, or
    TOO_LARGE. What came before counts, for the list."""

    def __init__(self, error):
        super().__init__(error)
        self.error = error


class Found(NamedTuple):
    """What a lookup found, before any cut."""

    # prometheus, victoriametrics, vmagent, or None.
    product: Optional[str]
    product_version: Optional[str]
    # QUERY, METADATA, or None: nothing tells a node_exporter from the rest.
    told_by: Optional[str]
    # {active, found, unanswered}.
    counts: dict
    # [(name, [address])], and [address].
    jobs: list
    unanswered: list
    # The list was not read to its end.
    truncated: bool


# --- One request ------------------------------------------------------------


def look(reader, target, address, deadline):
    """The Found of the Prometheus `target` at `address`, which was judged.
    Raises NoList, by `deadline`."""
    before = target.path.rstrip("/")

    def ask(path, read, most):
        def get(sock):
            response = send(sock, target, before + path)
            try:
                return read(response, deadline)
            finally:
                response.close()

        return reader.ask(target, address, deadline, get, most + MAX_FRAME_BYTES)

    try:
        targets = ask(_LIST, _read_list, MAX_LIST_BYTES)
    except _NotPrometheus:
        raise NoList(NOT_PROMETHEUS) from None
    except _Stopped as e:
        raise NoList(e.error) from None
    except Failed as e:
        raise NoList(_WORDS.get(e.error, e.error), presented=e.presented) from None

    def matching(name, match):
        return lambda response, deadline: _matches(response, deadline, name, match)

    asked = [(path, matching("result", targets.of_series)) for path in _QUERIES]
    for path, metric in zip(_METADATA, _METRICS, strict=True):
        about = functools.partial(targets.of_target, metric)
        asked.append((path, matching(None, about)))
    asked.append(("/metrics", _read_product))
    answers = _side_by_side(
        [lambda path=path, read=read: _answer(ask, path, read) for path, read in asked],
        deadline,
    )
    product = answers.pop()
    if not isinstance(product, tuple):
        product = (None, None)
    for answer in answers:
        if isinstance(answer, Exception):
            # This machine's trouble.
            raise answer
    if None in answers:
        # A list half judged would say "none" of servers nobody asked about.
        raise NoList(TIMEOUT)
    queries, metadata = answers[:2], answers[2:]
    told_by = None
    for told, two in ((METADATA, metadata), (QUERY, queries)):
        if any(answer is not False for answer in two):
            told_by = told
    exporters = None
    if told_by is not None:
        exporters = set().union(*(answer for answer in answers if answer))
    jobs, unanswered, counts = targets.sorted_out(exporters)
    return Found(*product, told_by, counts, jobs, unanswered, targets.cut)


def _answer(ask, path, read):
    """What `read` makes of the answer at `path`, False when it is refused,
    None when it did not end in time, the exception when what broke is here."""
    try:
        return ask(path, read, MAX_ANSWER_BYTES)
    except (_NotPrometheus, _Stopped):
        return False
    except Failed as e:
        return None if e.error == TIMEOUT else False
    except Exception as e:
        return e


def _side_by_side(calls, deadline):
    """What each of `calls` returns, None for one that does not end by
    `deadline`. Their sockets end then too, and their threads with them."""
    answers: list = [None] * len(calls)

    def run(at):
        answer = calls[at]()
        # The deadline may have passed while the last bytes were read.
        if time.monotonic() <= deadline:
            answers[at] = answer

    threads = []
    for at in range(len(calls)):
        thread = threading.Thread(
            target=run, args=(at,), name="prometheus-lookup", daemon=True
        )
        try:
            thread.start()
        except RuntimeError:
            # No thread left on this machine: this one, in turn.
            run(at)
        else:
            threads.append(thread)
    for thread in threads:
        thread.join(max(deadline - time.monotonic(), 0))
    return list(answers)


# --- A body -----------------------------------------------------------------


def _pieces(response, most):
    """The body as it arrives, `most` bytes of it, then _Stopped when that is
    not all of it. Never read() here: it waits for a whole piece, and loses
    what it holds when the connection breaks."""
    brought = 0
    while True:
        try:
            piece = response.read1(_PIECE)
        except TimeoutError:
            raise
        except Failed as e:
            # More bytes than the connection may bring.
            raise _Stopped(e.error) from None
        except (
            ConnectionError,
            ssl.SSLError,
            http.client.HTTPException,
            # What http.client lets out of a chunk's size that is no size.
            ValueError,
            OverflowError,
        ):
            raise _Stopped(REFUSED) from None
        if not piece:
            break
        yield piece[: most - brought]
        brought += len(piece)
        if brought > most:
            raise _Stopped(TOO_LARGE)
    if response.length:
        raise _Stopped(REFUSED)


class _Json:
    """A JSON text read from its pieces as it comes, a value at a time.

    `framed`: the answer said where its body ends, so a text that ends too soon
    is no JSON; else the connection's end is all there was, and it was cut."""

    _decoder = json.JSONDecoder(parse_int=float)

    def __init__(self, pieces, framed, deadline):
        self._pieces = pieces
        self._deadline = deadline
        self._utf8 = codecs.getincrementaldecoder("utf-8")("replace")
        # What is held of the text, and how far it was read.
        self._text = ""
        self._at = 0
        # The items given of the arrays that have a `most`.
        self._counted = 0
        # Once the last piece came: the error of a text that ends too soon, and
        # whether no piece is missing.
        self._end: Optional[str] = None
        self._whole = False
        self._framed = framed

    def _more(self, wanted=1):
        """`wanted` characters more, or what is left. Joined once: a piece can
        be one byte."""
        texts = [self._text[self._at :]]
        while wanted > 0 and self._end is None:
            try:
                piece = next(self._pieces)
            except StopIteration:
                self._end = NOT_PROMETHEUS if self._framed else REFUSED
                self._whole = True
                # A character that lacks its last bytes is one all the same.
                piece = b""
            except _Stopped as e:
                self._end = e.error
                break
            texts.append(self._utf8.decode(piece, self._whole))
            wanted -= len(texts[-1])
        self._text = "".join(texts)
        self._at = 0

    def _too_short(self):
        return _NotPrometheus() if self._end == NOT_PROMETHEUS else _Stopped(self._end)

    def _goes_on(self):
        """Whether a character that is no blank stays to be read."""
        while True:
            self._at = _BLANKS.match(self._text, self._at).end()
            if self._at < len(self._text):
                return True
            if self._end is not None:
                return False
            self._more()

    def _next(self):
        """The next character that is no blank, which stays to be read."""
        if not self._goes_on():
            raise self._too_short()
        return self._text[self._at]

    def _take(self, expected):
        character = self._next()
        if character not in expected:
            raise _NotPrometheus
        self._at += 1
        return character

    def value(self, last=False) -> Any:
        """The value that comes next, built whole. With `last`, nothing after it is
        waited for: it is tried again at each of its first pieces, a real target
        having two or three."""
        soon = 50 if last else 0
        if time.monotonic() > self._deadline:
            # Here too: the socket's own waits do not see a text already read.
            raise TimeoutError
        self._next()
        while True:
            try:
                value, end = self._decoder.raw_decode(self._text, self._at)
            except (ValueError, RecursionError):
                pass
            else:
                # A number that ends the text can have more digits, and one
                # before these its decimals or its exponent.
                if (
                    self._text[end : end + 1] not in ("", ".", "e", "E")
                    or self._end is not None
                ):
                    if end - self._at > MAX_ITEM:
                        raise _Stopped(TOO_LARGE)
                    self._at = end
                    return value
            held = len(self._text) - self._at
            if held > MAX_ITEM:
                raise _Stopped(TOO_LARGE)
            if self._end is not None:
                raise self._too_short()
            # Twice as much before it is tried again: each character is then
            # read a few times at most, however long the value.
            self._more(1 if soon > 0 else min(held, MAX_ITEM + 1 - held))
            soon -= 1

    def members(self):
        """The names of an object. The caller reads each one's value."""
        self._take("{")
        if self._next() == "}":
            self._take("}")
            return
        while True:
            name = self.value()
            if not isinstance(name, str):
                raise _NotPrometheus
            self._take(":")
            yield name
            if self._take(",}") == "}":
                return

    def items(self, most=None):
        """Each item. With `most`, that many in the whole answer, however many
        arrays it holds, and what follows them is not waited for."""
        self._take("[")
        if self._next() == "]":
            self._take("]")
            return
        while True:
            if most is not None:
                if self._counted == most:
                    raise _Stopped(TOO_LARGE)
                self._counted += 1
            yield self.value(self._counted == most)
            if self._take(",]") == "]":
                return

    def holds_items(self):
        return self._next() == "["

    def skip(self):
        if self.holds_items():
            for _item in self.items():
                pass
        else:
            self.value()

    def end(self):
        """Nothing but blanks may follow, and the body came whole."""
        if self._goes_on():
            raise _NotPrometheus
        if not self._whole:
            raise self._too_short()


def _is_remark(warning, of_a_list):
    """Whether `warning` is not about a store that did not answer."""
    if of_a_list and warning == _NO_LIST_THERE:
        return True
    return isinstance(warning, str) and _REMARK.match(warning) is not None


def _items(response, deadline, most, name, items=None, in_part=True, types=None):
    """The items of the array `name` of Prometheus' `data`, or of `data` itself
    without a name. Raises after the last one unless the answer is whole, and,
    without `in_part`, when what answers says that it is not.
    With `types`, a `resultType` that is none of them is refused, wherever it
    stands."""
    # As http.client understood it: None for a length it passed over.
    framed = response.chunked or response.length is not None
    unread = end_unread(response)
    text = _Json(_pieces(response, most), framed, deadline)
    succeeded = there = False
    for member in text.members():
        if member == "status":
            succeeded = text.value() == "success"
            if not succeeded:
                raise _NotPrometheus
        elif member == "isPartial" and not in_part:
            if text.value() is True:
                raise _Partial
        elif member == "warnings" and not in_part and text.holds_items():
            # A store or a remote read that did not answer is said here alone, by
            # Thanos and by Prometheus, beside what is said of the query.
            if not all(_is_remark(one, name is None) for one in text.items()):
                raise _Partial
        elif member != "data":
            text.skip()
        elif name is None:
            there = True
            yield from text.items()
        else:
            for part in text.members():
                if part == name:
                    there = True
                    yield from text.items(items)
                elif part == "resultType" and types is not None:
                    if text.value() not in types:
                        raise _OtherType
                else:
                    text.skip()
    if not (succeeded and there):
        raise _NotPrometheus
    text.end()
    if unread:
        raise _Stopped(REFUSED)


def _labels(item, name):
    """The labels `item` holds under `name`."""
    labels = item.get(name) if isinstance(item, dict) else None
    if not isinstance(labels, dict) or not all(
        isinstance(value, str) for value in labels.values()
    ):
        raise _NotPrometheus
    return labels


# --- The list of targets ------------------------------------------------------


def _read_list(response, deadline):
    if response.status != 200:
        raise NoList(_STATUS.get(response.status, HTTP_ERROR), response.status)
    targets = _Targets()
    try:
        for item in _items(
            response, deadline, MAX_LIST_BYTES, "activeTargets", MAX_TARGETS
        ):
            targets.add(item)
    except _Stopped:
        if not targets.active:
            raise
        targets.cut = True
    targets.sort()
    return targets


def address_of(url):
    """[scheme, host, port, path] of a scrape URL, None when it cannot be taken
    apart.

    A target written with a user and a password that hold a '/', a '?' or a '#'
    reads as another machine and another page: an '@' that is not right before
    the host says it, wherever it stands."""
    match = _URL.fullmatch(url) if isinstance(url, str) else None
    if match is None:
        return None
    scheme, ipv6, host, port, path = match.groups()
    port = int(port or (443 if scheme == "https" else 80))
    # One spelling for one machine.
    host = str(ip_literal(ipv6) or host or "").lower()
    if not host or not 0 < port <= 65535:
        return None
    return scheme, host, port, path or "/"


def _name(name):
    """What may be said of a job's name: all of it, or nothing."""
    if name is None or not _NAME.fullmatch(name):
        return None
    return name[:MAX_NAME_CHARS]


class _Kept(NamedTuple):
    """What is kept of a target with an address."""

    address: tuple
    up: bool
    job: Optional[str]
    labels: bytes


def _digest(names, labels):
    """What stands for the values of `labels` at `names`: ten labels weigh
    1 kB in memory, and a list can hold 100,000 targets."""
    values = json.dumps([names, [labels[name] for name in names]])
    return hashlib.blake2b(values.encode(), digest_size=16).digest()


class _Targets:
    """The active targets, found by their labels."""

    def __init__(self):
        self.active = 0
        self.cut = False
        self._kept = []
        # The digest of a target's labels -> itself, held once.
        self._by_labels = {}
        # The hash of an `instance` label -> the names of the labels of the
        # targets that have it: one tuple in a tuple, shared, for nearly all, a
        # set when they differ, then what sort() makes of it. Two instances of
        # one hash only cost one more look in _by_labels.
        self._by_instance = {}
        # The names of labels, the jobs, the ports and the paths, held once.
        self._shared = {}

    def add(self, item):
        labels = _labels(item, "labels")
        self.active += 1
        address = address_of(item.get("scrapeUrl"))
        if address is None or address[3].endswith("/federate"):
            return
        scheme, host, port, path = address
        address = (scheme, host, self._once(port), self._once(path))
        pool = item.get("scrapePool")
        job = labels.get("job") or (pool if isinstance(pool, str) else None) or None
        names = self._once(tuple(sorted(labels)))
        digest = _digest(names, labels)
        digest = self._by_labels.setdefault(digest, digest)
        up = item.get("health") == "up"
        self._kept.append(_Kept(address, up, self._once(job), digest))
        instance = labels.get("instance")
        if instance:
            known = self._by_instance.setdefault(hash(instance), self._once((names,)))
            if isinstance(known, set):
                known.add(names)
            elif names not in known:
                self._by_instance[hash(instance)] = {*known, names}

    def sort(self):
        """Once they are all here: the names that differ for one instance are
        filed under the one the fewest of them have, so that a series is
        compared with a few, not with each."""
        for instance, known in self._by_instance.items():
            if isinstance(known, set):
                often = Counter(chain.from_iterable(known))
                filed = self._by_instance[instance] = {}
                for names in known:
                    rarest = min(names, key=often.__getitem__)
                    filed.setdefault(rarest, []).append(names)

    def _once(self, value):
        return self._shared.setdefault(value, value)

    def of_series(self, item):
        """The labels of the targets a series is about: it holds them all."""
        series = _labels(item, "metric")
        known = self._by_instance.get(hash(series.get("instance")), ())
        if isinstance(known, dict):
            known = [names for name in series for names in known.get(name, ())]
        for names in known:
            if series.keys() >= set(names):
                yield from self._known(names, series)

    def of_target(self, metric, item):
        """The same, for an item of the metadata: it names the target, and its
        metric only when it was asked for all of them."""
        labels = _labels(item, "target")
        if item.get("metric", metric) == metric:
            yield from self._known(tuple(sorted(labels)), labels)

    def _known(self, names, labels):
        digest = self._by_labels.get(_digest(names, labels))
        if digest is not None:
            yield digest

    def sorted_out(self, exporters):
        """(jobs, unanswered, counts). `exporters`: the digests of the labels of
        the node_exporters, None when nothing tells them."""
        jobs = {}
        up = set()
        for one in self._kept:
            if not one.up:
                continue
            up.add(one.address)
            if (
                one.address[2] == NODE_EXPORTER_PORT
                if exporters is None
                else one.labels in exporters
            ):
                # A dict for its order, and an address once.
                jobs.setdefault(one.job, {})[one.address] = None
        unanswered = {}
        for one in self._kept:
            if one.address not in up and (
                one.job in jobs or one.address[2] == NODE_EXPORTER_PORT
            ):
                unanswered[one.address] = None
        counts = {
            "active": self.active,
            "found": len(set(chain.from_iterable(jobs.values()))),
            "unanswered": len(unanswered),
        }
        named = [(_name(job), list(addresses)) for job, addresses in jobs.items()]
        return named, list(unanswered), counts


# --- The questions about it ---------------------------------------------------


def _matches(response, deadline, name, match):
    """The digests of the targets that `match` finds in an answer."""
    if response.status != 200:
        raise _NotPrometheus
    found: set = set()
    for item in _items(response, deadline, MAX_ANSWER_BYTES, name):
        found.update(match(item))
    return found


_PRODUCTS = {"victoria-metrics-": "victoriametrics", "vmagent-": "vmagent"}


def _read_product(response, _deadline):
    """(product, version) as its own page says it, once it came whole."""
    if response.status != 200:
        raise _NotPrometheus
    names = ("prometheus_build_info", "vm_app_version")
    said = None, None
    unread = end_unread(response)
    pieces = _pieces(response, MAX_ANSWER_BYTES)
    for name, labels, _value in iter_samples(pieces, names.__contains__):
        if labels is None or said[0]:
            continue
        if name == names[0]:
            said = "prometheus", _version(labels.get("version"))
        for beginning, product in _PRODUCTS.items():
            if labels.get("version", "").startswith(beginning):
                version = labels.get("short_version", "").removeprefix("v")
                said = product, _version(version)
    if unread:
        raise _Stopped(REFUSED)
    return said


def _version(text):
    return text if text and _VERSION.fullmatch(text) else None
