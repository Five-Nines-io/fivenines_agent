"""The one JSON encoder of every payload the agent sends (#447).

json.dumps writes a float that is inf or nan as `Infinity` or `NaN`, which
are not JSON: a strict reader (the server's) rejects the whole document, so
one such value lost every collector's reading of that tick. Such a value
comes from a number a local service answered as JSON (Python reads `1e999`
as inf) or from arithmetic on one.

`encode(data)` encodes with allow_nan=False. In the common case that is the
whole cost: the C encoder checks each float it writes anyway. Only when it
refuses a value is the payload walked: a copy is made with each non-finite
float replaced by None (unknown, the posture of every collector: one value
goes null, never the whole tick), and encoded again with allow_nan=False, so
no path can ever send Infinity or NaN. A dict KEY that is a non-finite float
is not replaced (no key stands for it): the encoding raises ValueError
then, and the walk raises it for a circular reference, as json does: the
callers drop that payload with an error line, as they did before for a
value json cannot encode.

The key paths replaced are logged at error once per distinct set, then at
debug (the last REMEMBERED_SETS sets per caller remembered, so two sets that
alternate are each said once). A set is told by the exact keys of its paths
(a digest per path, chained level by level), never by what a line shows. A
path is shown as its keys joined by `/`, a list index written `[]`; a key is
named only when it is a plain word of SAFE_SEGMENT, else `*` (a key can be a
unit, container, queue or database name another account chose), and a
path is cut only between whole keys, before MAX_PATH_CHARS, so log_safe
reads every key it shows whole (cut inside one, a token lost what redact()
knows it by). A line names at most MAX_LOGGED_PATHS paths.
"""

import hashlib
import json
import math
import re
import threading
from collections import OrderedDict
from typing import NamedTuple

from fivenines_agent.debug import log
from fivenines_agent.scrub import log_safe

# How many distinct paths a log line names, and how long the shown part of
# each may be.
MAX_LOGGED_PATHS = 10
MAX_PATH_CHARS = 200
# How many distinct shown paths one encoding keeps for its line.
MAX_TRACKED_PATHS = 256
# How many distinct path digests one encoding keeps to tell its set; past
# it, the set is told by a digest of every path in walk order.
MAX_PATH_DIGESTS = 4096
# How many path sets, per caller label, are remembered as already logged.
REMEMBERED_SETS = 16
# The ValueError of a payload nested deeper than json encodes. json.dumps
# is called right in encode, never through a helper of its own: one more
# frame would refuse a payload one level shallower than json does.
TOO_DEEP = "payload nested deeper than json encodes"
# A key a log line names as it is; any other is `*`.
SAFE_SEGMENT = re.compile(r"[A-Za-z0-9_.-]{1,64}")

_logged_lock = threading.Lock()
# Per caller label, the digests of the path sets logged at error, oldest
# first.
_logged_sets: dict = {}


class _Path(NamedTuple):
    """Where a value sits: what a line shows of it (at most MAX_PATH_CHARS
    of whole keys, then `...`), and a digest of its exact keys. Each level
    holds its own, so a deep payload costs one bounded string per level,
    never a copy of its whole prefix."""

    shown: str
    cut: bool
    digest: bytes


_ROOT = _Path("", False, b"")


class _Replaced:
    """The non-finite values one encoding replaced: how many, the distinct
    paths a line may show, and what tells their set apart."""

    def __init__(self):
        self.count = 0
        self.shown = set()
        self.shown_overflow = False
        self.digests = set()
        self.overflow = False
        self._stream = hashlib.sha256()

    def add(self, path):
        self.count += 1
        self._stream.update(path.digest)
        if path.digest in self.digests or len(self.digests) < MAX_PATH_DIGESTS:
            self.digests.add(path.digest)
        else:
            self.overflow = True
        if path.shown in self.shown or len(self.shown) < MAX_TRACKED_PATHS:
            self.shown.add(path.shown)
        else:
            self.shown_overflow = True

    def digest(self):
        """Equal for two encodings that replaced the same set of paths. Past
        MAX_PATH_DIGESTS it is the walk-order digest of every path: a set
        that big is told apart from any other, at the cost of a line when
        only its order or a count in it changed."""
        if self.overflow:
            return "stream:" + self._stream.hexdigest()
        return "set:" + hashlib.sha256(b"".join(sorted(self.digests))).hexdigest()


def encode(data, label="payload"):
    """`data` as UTF-8 JSON bytes, a non-finite float sent as null.

    Raises TypeError for a value json cannot encode and ValueError for a
    circular reference, a non-finite float used as a dict key, or a
    payload nested deeper than json encodes (its RecursionError, which no
    caller catches, as a ValueError).
    """
    try:
        return json.dumps(data, allow_nan=False).encode("utf-8")
    except RecursionError as e:
        # Not walked: nothing to replace makes it encodable.
        raise ValueError(TOO_DEEP) from e
    except ValueError:
        replaced = _Replaced()
        cleaned = _finite_copy(data, replaced)
        if not replaced.count:
            raise
    try:
        encoded = json.dumps(cleaned, allow_nan=False).encode("utf-8")
    except RecursionError as e:
        raise ValueError(TOO_DEEP) from e
    # Said only of a payload that goes: one refused here is the caller's
    # error line.
    _log_replaced(label, replaced)
    return encoded


def _finite_copy(data, replaced):
    """A copy of `data` with every non-finite float None, each noted in
    `replaced`.

    Iterative: the payload was already nested as deep as json's C encoder
    accepts, and a recursive walk takes more of the interpreter's recursion
    limit per level than it does. A container met again inside itself is
    refused as json refuses it."""
    active = set()
    result, frame = _enter(data, _ROOT, replaced, active)
    stack = [frame] if frame else []
    while stack:
        items, copy, path, ident = stack[-1]
        is_list = isinstance(copy, list)
        for key, item in items:
            if isinstance(item, (float, dict, list, tuple)):
                value, sub = _enter(item, _child(path, key, is_list), replaced, active)
            else:
                value, sub = item, None
            if is_list:
                copy.append(value)
            else:
                copy[key] = value
            if sub:
                stack.append(sub)
                break
        else:
            active.discard(ident)
            stack.pop()
    return result


def _enter(value, path, replaced, active):
    """(what stands for `value` in the copy, the frame that fills it in or
    None)."""
    if isinstance(value, float):
        if math.isfinite(value):
            return value, None
        replaced.add(path)
        return None, None
    if isinstance(value, (dict, list, tuple)):
        if id(value) in active:
            raise ValueError("Circular reference detected")
        active.add(id(value))
        if isinstance(value, dict):
            copy, items = {}, iter(value.items())
        else:
            copy, items = [], iter(enumerate(value))
        return copy, (items, copy, path, id(value))
    return value, None


def _child(path, key, is_list):
    if is_list:
        segment, exact = "[]", b"[]"
    else:
        segment = _segment(key)
        exact = f"{type(key).__name__}:{key!r}".encode("utf-8", "backslashreplace")
    digest = hashlib.sha256(path.digest + b"\0" + exact).digest()
    if path.cut:
        return _Path(path.shown, True, digest)
    shown = f"{path.shown}/{segment}" if path.shown else segment
    if len(shown) > MAX_PATH_CHARS:
        return _Path(f"{path.shown}/..." if path.shown else "...", True, digest)
    return _Path(shown, False, digest)


def _segment(key):
    key = key if isinstance(key, str) else repr(key)
    return key if SAFE_SEGMENT.fullmatch(key) else "*"


def _log_replaced(label, replaced):
    digest = replaced.digest()
    with _logged_lock:
        logged = _logged_sets.setdefault(label, OrderedDict())
        repeated = digest in logged
        logged[digest] = True
        logged.move_to_end(digest)
        while len(logged) > REMEMBERED_SETS:
            logged.popitem(last=False)
    paths = sorted(replaced.shown)
    shown = [
        log_safe(path) if path else "(the whole payload)"
        for path in paths[:MAX_LOGGED_PATHS]
    ]
    more = len(paths) - len(shown)
    where = ", ".join(shown)
    if more:
        where += f" and {more}{'+' if replaced.shown_overflow else ''} more"
    log(
        f"Non-finite number(s) in the {label} sent as null: "
        f"{replaced.count} value(s) at {where}",
        "debug" if repeated else "error",
    )
