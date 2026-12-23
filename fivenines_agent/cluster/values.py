"""Kubernetes' values as docs/kubernetes-contract.md (3.3) writes them.

Every function takes whatever JSON held and never raises: a value of another
type, or out of range, is None, which the contract reads as "unknown".
"""

import ipaddress
import math
import re
from datetime import datetime, timezone
from fractions import Fraction
from functools import lru_cache

STRING_MAX = 255
COUNT_MAX = 2**31 - 1
BYTES_MAX = 2**63 - 1
EXIT_CODE_MIN = -(2**31)

# C0, DEL and C1 control characters, each to a blank.
_CONTROLS: dict[int, str] = {c: " " for c in (*range(0x20), *range(0x7F, 0xA0))}

_UUID_RE = re.compile(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}")
_TIME_RE = re.compile(
    r"([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2})(\.[0-9]{1,9})?Z"
)
_TIME_FORMAT = "%Y-%m-%dT%H:%M:%S"

# The grammar of a Kubernetes quantity, without a sign: none we read has one.
_QUANTITY_MAX = 64
_QUANTITY_RE = re.compile(
    r"([0-9]+(?:\.[0-9]*)?|\.[0-9]+)([numkMGTPE]|[KMGTPE]i|[eE][+-]?[0-9]{1,2})?"
)
_SCALES: dict[str | None, Fraction] = {
    None: Fraction(1),
    "n": Fraction(1, 10**9),
    "u": Fraction(1, 10**6),
    "m": Fraction(1, 1000),
    "k": Fraction(1000),
    **{unit: Fraction(1000**power) for power, unit in enumerate("MGTPE", 2)},
    **{f"{unit}i": Fraction(1024**power) for power, unit in enumerate("KMGTPE", 1)},
}


def obj(value):
    """`value` when it is a JSON object, else an empty one."""
    return value if isinstance(value, dict) else {}


def objects(value):
    """The JSON objects of a list; Kubernetes writes an empty one as null."""
    return [v for v in value if isinstance(v, dict)] if isinstance(value, list) else []


def clean(value, limit):
    """`value` cut at `limit` characters, without control characters nor half
    a surrogate pair (JSON can spell one, and no UTF-8 can hold it)."""
    if not isinstance(value, str):
        return None
    cut = value[:limit].encode("utf-8", errors="replace").decode("utf-8")
    return cut.translate(_CONTROLS).strip() or None


def string(value):
    return clean(value, STRING_MAX)


def uuid(value):
    if not isinstance(value, str):
        return None
    value = value.lower()
    return value if _UUID_RE.fullmatch(value) else None


def boolean(value):
    return value if isinstance(value, bool) else None


def flag(value):
    """A boolean Kubernetes leaves out when it is false."""
    return False if value is None else boolean(value)


def _within(value, low, high):
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value if low <= value <= high else None


def count(value):
    return _within(value, 0, COUNT_MAX)


def size(value):
    """A number of bytes given as an integer."""
    return _within(value, 0, BYTES_MAX)


def counter(value):
    """A count Kubernetes leaves out when it is 0."""
    return 0 if value is None else count(value)


def exit_code(value):
    return _within(value, EXIT_CODE_MIN, COUNT_MAX)


def total(counts):
    """The sum of `counts`; None when one is unknown."""
    counts = list(counts)
    return None if None in counts else count(sum(counts))


def seconds(value):
    """A Kubernetes time in seconds since 1970. None for one it left at its
    zero value (year 1, or 1970 from a container runtime)."""
    match = _TIME_RE.fullmatch(value) if isinstance(value, str) else None
    if match is None:
        return None
    try:
        parsed = datetime.strptime(match[1], _TIME_FORMAT)
    except ValueError:
        return None
    moment = int(parsed.replace(tzinfo=timezone.utc).timestamp())
    return moment if moment > 0 else None


def instant(value):
    """seconds(), with the fraction an event can have."""
    at = seconds(value)
    return at and at + float(_TIME_RE.fullmatch(value)[2] or 0)


def moment(at):
    """Seconds since 1970 as the contract writes a time."""
    if at is None:
        return None
    return datetime.fromtimestamp(at, timezone.utc).strftime(_TIME_FORMAT) + "Z"


def time(value):
    return moment(seconds(value))


@lru_cache(maxsize=4096)
def _amount(value):
    match = _QUANTITY_RE.fullmatch(value)
    if match is None:
        return None
    number, suffix = match.groups()
    if suffix in _SCALES:
        scale = _SCALES[suffix]
    else:
        scale = Fraction(10) ** int(suffix[1:])
    return Fraction(number) * scale


def quantity(value):
    """The exact number "100m" or "1.5Gi" stands for."""
    if not isinstance(value, str) or len(value) > _QUANTITY_MAX:
        return None
    return _amount(value)


def _summed(quantities, factor, high):
    """Added up, then rounded up, in Kubernetes' order."""
    amounts = [quantity(value) for value in quantities]
    if None in amounts:
        return None
    return _within(math.ceil(sum(amounts) * factor), 0, high)


def cpu_millis(*quantities):
    """Thousandths of a CPU."""
    return _summed(quantities, 1000, COUNT_MAX)


def bytes_of(*quantities):
    return _summed(quantities, 1, BYTES_MAX)


def quantity_count(value):
    """A count written as a quantity, such as a node's pods."""
    return _summed([value], 1, COUNT_MAX)


def ip(value):
    """An address without port, prefix or zone."""
    if not isinstance(value, str) or "%" in value:
        return None
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return None
