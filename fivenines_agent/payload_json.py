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

The key paths replaced are logged at error once per distinct set (list
indexes written `[]`, at most MAX_LOGGED_PATHS of them, each through
log_safe since a key can be a unit or container name), then at debug while
the same set repeats.
"""

import json
import math
import threading

from fivenines_agent.debug import log
from fivenines_agent.scrub import log_safe

# How many distinct paths a log line names, and how long each may be.
MAX_LOGGED_PATHS = 10
MAX_PATH_CHARS = 200

_logged_lock = threading.Lock()
# The last path set logged at error, per caller label.
_last_logged: dict = {}


def encode(data, label="payload"):
    """`data` as UTF-8 JSON bytes, a non-finite float sent as null.

    Raises TypeError for a value json cannot encode and ValueError for a
    circular reference or a non-finite float used as a dict key.
    """
    try:
        return json.dumps(data, allow_nan=False).encode("utf-8")
    except ValueError:
        replaced = []
        cleaned = _finite_copy(data, "", replaced, set())
        if not replaced:
            raise
    encoded = json.dumps(cleaned, allow_nan=False).encode("utf-8")
    # Said only of a payload that goes: one refused here is the caller's
    # error line.
    _log_replaced(label, replaced)
    return encoded


def _finite_copy(value, path, replaced, active):
    """A copy of `value` with every non-finite float None, the path of each
    appended to `replaced`. `active` holds the ids of the containers being
    walked: a cycle is refused as json refuses it."""
    if isinstance(value, float):
        if math.isfinite(value):
            return value
        replaced.append(path)
        return None
    if isinstance(value, dict):
        if id(value) in active:
            raise ValueError("Circular reference detected")
        active.add(id(value))
        copy = {
            key: _finite_copy(item, _key_path(path, key), replaced, active)
            for key, item in value.items()
        }
        active.discard(id(value))
        return copy
    if isinstance(value, (list, tuple)):
        if id(value) in active:
            raise ValueError("Circular reference detected")
        active.add(id(value))
        item_path = path + "[]"
        copy = [_finite_copy(item, item_path, replaced, active) for item in value]
        active.discard(id(value))
        return copy
    return value


def _shown(path):
    return log_safe(path[:MAX_PATH_CHARS]) if path else "(the whole payload)"


def _key_path(path, key):
    key = key if isinstance(key, str) else repr(key)
    return f"{path}.{key}" if path else key


def _log_replaced(label, replaced):
    paths = sorted(set(replaced))
    shown = [_shown(path) for path in paths[:MAX_LOGGED_PATHS]]
    path_set = (tuple(shown), len(paths))
    with _logged_lock:
        repeated = _last_logged.get(label) == path_set
        _last_logged[label] = path_set
    more = len(paths) - len(shown)
    where = ", ".join(shown) + (f" and {more} more" if more else "")
    log(
        f"Non-finite number(s) in the {label} sent as null: "
        f"{len(replaced)} value(s) at {where}",
        "debug" if repeated else "error",
    )
