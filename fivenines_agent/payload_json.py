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
alternate are each said once). A path is its keys joined by `/`, a list
index written `[]`; a key is named only when it is a plain word of
SAFE_SEGMENT, else `*`: a key can be a unit, container, queue or database
name another account chose, and a connection string or a `password=...`
there must never reach the journal (redact() alone did not hide every
shape once a path was cut). A line names at most MAX_LOGGED_PATHS paths,
each cut to MAX_PATH_CHARS.
"""

import hashlib
import json
import math
import re
import threading
from collections import OrderedDict

from fivenines_agent.debug import log
from fivenines_agent.scrub import log_safe

# How many distinct paths a log line names, and how long each may be.
MAX_LOGGED_PATHS = 10
MAX_PATH_CHARS = 200
# How many distinct paths one encoding keeps: the count goes on past it.
MAX_TRACKED_PATHS = 256
# How many path sets, per caller label, are remembered as already logged.
REMEMBERED_SETS = 16
# A key a log line names as it is; any other is `*`.
SAFE_SEGMENT = re.compile(r"[A-Za-z0-9_.-]{1,64}")

_logged_lock = threading.Lock()
# Per caller label, the digests of the path sets logged at error, oldest
# first.
_logged_sets: dict = {}


class _Replaced:
    """The non-finite values one encoding replaced: how many, their distinct
    paths (at most MAX_TRACKED_PATHS), and a digest of every path in the
    order the walk met them, which names the set once there are more."""

    def __init__(self):
        self.count = 0
        self.paths = set()
        self.overflow = False
        self._stream = hashlib.sha256()

    def add(self, path):
        text = "/".join(path)[:MAX_PATH_CHARS]
        self.count += 1
        self._stream.update(text.encode("ascii") + b"\n")
        if text in self.paths or len(self.paths) < MAX_TRACKED_PATHS:
            self.paths.add(text)
        else:
            self.overflow = True

    def digest(self):
        """Equal for two encodings that replaced the same set of paths. Past
        MAX_TRACKED_PATHS it is the walk-order digest: a set that big is
        told apart from any other, at the cost of a line when only its
        order changed."""
        if self.overflow:
            return "stream:" + self._stream.hexdigest()
        paths = "\n".join(sorted(self.paths)).encode("ascii")
        return "set:" + hashlib.sha256(paths).hexdigest()


def encode(data, label="payload"):
    """`data` as UTF-8 JSON bytes, a non-finite float sent as null.

    Raises TypeError for a value json cannot encode and ValueError for a
    circular reference or a non-finite float used as a dict key.
    """
    try:
        return json.dumps(data, allow_nan=False).encode("utf-8")
    except ValueError:
        replaced = _Replaced()
        cleaned = _finite_copy(data, replaced)
        if not replaced.count:
            raise
    encoded = json.dumps(cleaned, allow_nan=False).encode("utf-8")
    # Said only of a payload that goes: one refused here is the caller's
    # error line.
    _log_replaced(label, replaced)
    return encoded


def _finite_copy(data, replaced):
    """A copy of `data` with every non-finite float None, each noted in
    `replaced`.

    Iterative: the payload was already nested as deep as json's C encoder
    accepts, and a recursive walk takes more of the interpreter's recursion
    limit per level than it does (a RecursionError, which no caller
    catches). A container met again inside itself is refused as json
    refuses it. A path is a tuple of its keys, so a deep path shares its
    prefix instead of copying it."""
    active = set()
    result, frame = _enter(data, (), replaced, active)
    stack = [frame] if frame else []
    while stack:
        items, copy, path, ident = stack[-1]
        is_list = isinstance(copy, list)
        for key, item in items:
            if isinstance(item, (float, dict, list, tuple)):
                segment = "[]" if is_list else _segment(key)
                value, sub = _enter(item, path + (segment,), replaced, active)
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
    paths = sorted(replaced.paths)
    shown = [
        log_safe(path) if path else "(the whole payload)"
        for path in paths[:MAX_LOGGED_PATHS]
    ]
    more = len(paths) - len(shown)
    where = ", ".join(shown)
    if more:
        where += f" and {more}{'+' if replaced.overflow else ''} more"
    log(
        f"Non-finite number(s) in the {label} sent as null: "
        f"{replaced.count} value(s) at {where}",
        "debug" if repeated else "error",
    )
