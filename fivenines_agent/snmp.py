"""
SNMP network device polling collector.

Uses net-snmp CLI tools (snmpget, snmpbulkwalk) via subprocess.
No Python SNMP library dependency -- just parse CLI output.

Architecture:
  sync_config["snmp_targets"]
       |
       v
  snmp_metrics(targets, tick_started)
       |
       +---> Check shutil.which("snmpget")
       +---> Report polls kept in flight that have finished; skip the
       |         devices whose poll is still running
       +---> Filter due devices (_is_device_due), oldest poll first
       +---> ThreadPoolExecutor.submit(_poll_device) per due device,
       |         results read against a 30s batch deadline (queued:
       |         cancelled; running: kept in _in_flight);
       |         each thread runs subprocess.run(["snmpget"/...])
       +---> Aggregate results into {"devices": [...]}
       +---> Append cached successes of not-due devices (_replay_cached;
       |         a failed poll evicts the device's entry)
       |
       v
  data["snmp_metrics"] = {"devices": [...]}

Thread safety: each worker thread runs its own subprocess.
No shared mutable state between threads.
"""

import codecs
import hashlib
import ipaddress
import json
import locale
import math
import re
import shutil
import subprocess
import sys
import threading
import time
from collections import namedtuple
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait

from fivenines_agent.check_address import is_hostname
from fivenines_agent.debug import log
from fivenines_agent.env import dry_run
from fivenines_agent.scrub import log_safe, scrub_message
from fivenines_agent.subprocess_utils import get_clean_env


# Module-level singleton
_collector = None

# OID constants
OID_SYS_NAME = "1.3.6.1.2.1.1.5.0"
OID_SYS_DESCR = "1.3.6.1.2.1.1.1.0"
OID_SYS_UPTIME = "1.3.6.1.2.1.1.3.0"
# sysObjectID: what the server detects a device's template by (agent 1.24.4)
OID_SYS_OBJECT_ID = "1.3.6.1.2.1.1.2.0"

# ifTable and ifXTable prefixes
IF_TABLE_PREFIX = "1.3.6.1.2.1.2.2.1"
IF_XTABLE_PREFIX = "1.3.6.1.2.1.31.1.1.1"

# ifTable column number -> (bucket, field_name, converter)
IFTABLE_COLUMNS = {
    "1": ("meta", "if_index", int),
    "3": ("meta", "if_type", int),
    "7": ("meta", "if_admin_status", lambda v: max(0, int(v) - 1)),
    "8": ("meta", "if_oper_status", lambda v: max(0, int(v) - 1)),
    "10": ("counter", "bytes_in", int),
    "11": ("counter", "packets_in", int),
    "13": ("counter", "discards_in", int),
    "14": ("counter", "errors_in", int),
    "16": ("counter", "bytes_out", int),
    "17": ("counter", "packets_out", int),
    "19": ("counter", "discards_out", int),
    "20": ("counter", "errors_out", int),
}

# ifXTable column number -> (bucket, field_name, converter)
IFXTABLE_COLUMNS = {
    "1": ("meta", "if_name", str),
    "3": ("counter", "broadcast_in", int),
    "5": ("counter", "broadcast_out", int),
    "6": ("hc", "bytes_in", int),
    "10": ("hc", "bytes_out", int),
    "15": ("meta", "if_speed", lambda v: int(v) * 1000000),
    "18": ("meta", "if_alias", str),
}

# How a line of an ifName cell starts, its leading dot off.
_IF_NAME = IF_XTABLE_PREFIX + ".1."

# What net-snmp prints before the value when a device answers with another
# type than the MIB declares (snmplib/mib.c).
_WRONG_TYPE = re.compile(r"^Wrong Type \(should be [^)]*\): ")

# net-snmp types whose value is a number (Float, Int64 and UInt64 come
# wrapped in "Opaque: ").
_NUMERIC_TYPES = frozenset(
    (
        "INTEGER",
        "Gauge32",
        "Counter32",
        "Counter64",
        "Timeticks",
        "Float",
        "Int64",
        "UInt64",
    )
)

# How much of a custom OID value that is not a number, or of a refused OID,
# its error quotes.
_VALUE_IN_ERROR_CHARS = 64

# A custom OID as the agent polls it: numeric, a leading dot allowed (#279),
# and only what net-snmp reads as written: it parses each sub-id with
# strtoul(base 0), so a leading zero is octal ("08" is refused, "010" asks
# for 8 and is never matched), and takes at most MAX_OID_LEN (128) of them.
_NUMERIC_OID = re.compile(r"\.?(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){0,127}")

# The device address forms the server's format rule accepts
# (NetworkDevice.parse_poll_address): an IPv4 address or an RFC 1123 host
# name, either with an optional ":port", a bare IPv6 address, or a bracketed
# one with a port. Anything else is refused before snmpget sees it, because
# net-snmp picks its transport from the address itself ("tcp:", "unix:/...",
# "alias:"), and the server checks the format only when the address changes.
_ZONE_ID = re.compile(r"[A-Za-z0-9_]+")
_PORT = r"(?P<port>[1-9][0-9]{0,4})"
_WITH_PORT = re.compile(r"(?P<address>[^:\[\]]+):" + _PORT)
# net-snmp's transport prefixes (each domain's prefix[] in 5.9.4's
# snmplib/transports, matched case-insensitively by find_tdomain): an operand
# "<prefix>:<rest>" selects that transport whatever <rest> is, so a host name
# such as "tcp" may be polled bare but never with a port.
_NETSNMP_TRANSPORTS = frozenset(
    (
        "aal5pvc",
        "alias",
        "dtls",
        "dtls6",
        "dtlsudp",
        "dtlsudp6",
        "ipv6",
        "ipx",
        "pvc",
        "ssh",
        "std",
        "tcp",
        "tcp6",
        "tcpipv6",
        "tcpv6",
        "tls",
        "tlstcp",
        "udp",
        "udp6",
        "udpipv6",
        "udpshared",
        "udpv6",
        "unix",
    )
)
_BRACKETED_IPV6_WITH_PORT = re.compile(r"\[(?P<address>[^\[\]]+)\]:" + _PORT)

# Settings
SNMP_TIMEOUT = 5  # seconds per SNMP request (-t flag)
SNMP_RETRIES = 1  # retry once on UDP packet loss (-r flag)
EXECUTOR_TIMEOUT = 30  # safety net for entire batch
MAX_WORKERS = 10  # max concurrent device polls
# A poll kept in flight ends within ~60s by its own subprocess timeouts; one
# still running this long after its tick started is stuck (an snmpget in
# uninterruptible sleep), and its device reports a counted failure each tick.
IN_FLIGHT_LIMIT = 180

# The target fields a poll reads (_build_base_args, _poll_device): a change
# to any of them is a different target. The interval only decides when.
# Not "reads" (the server's design, docs/designs/snmp-templates.md 2.1): a
# changed read list neither re-polls the device nor drops its cached result;
# each read keeps its own schedule (SNMPCollector._read_state, _due_reads),
# due at once when its definition changes.
POLLING_FIELDS = (
    "ip", "port", "version", "community", "username", "security_level",
    "auth_protocol", "auth_password", "priv_protocol", "priv_password",
    "capabilities", "custom_oids",
)

# --- Template reads (agent 1.24.4, server epic #3084, design section 2) ---
#
# A target's "reads" list asks for scalars (`get`, one snmpget) and tables
# (`walk`, one snmpbulkwalk per listed column), each on its own cadence. The
# agent returns the raw values; the server interprets them. Older servers
# send no "reads", and nothing below runs.
MAX_READS = 32  # per target; the 33rd and beyond answer a config_error
# How many entries of a (hostile) list are looked at: each costs a little
# work and, past MAX_READS, one config_error entry in the payload.
MAX_READS_SCANNED = 256
MAX_GET_OIDS = 20
MAX_WALK_COLUMNS = 16
DEFAULT_MAX_ROWS = 256
MAX_ROWS_LIMIT = 1000
DEFAULT_EVERY = 300
MAX_EVERY = 86400
READ_ID_MAX_CHARS = 64
# A column is a sub-identifier: net-snmp reads it as an unsigned 32-bit int.
MAX_SUB_ID = 4294967295
_READ_ID = re.compile(r"[a-z0-9_]+(?:\.[a-z0-9_]+)*")
# Numeric, WITHOUT a leading dot (the contract's spelling, and the key a
# `get` value is returned under), each sub-id as net-snmp reads it (see
# _NUMERIC_OID). A table entry leaves room for its column: net-snmp takes at
# most 128 sub-ids in all.
_READ_OID = re.compile(r"(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){0,127}")
_READ_ENTRY_OID = re.compile(r"(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){0,126}")
# How long past the batch deadline a reads job is waited for: its commands
# are killed AT the deadline (their timeouts are clipped to it), so this only
# covers the kill and the parse. The run_privileged posture (+2s).
READS_GRACE = 2
# How much a device's reads may print in one poll, all reads together (one
# column's walk alone may not print more): past it the read is an
# snmp_error, never a short table (design 2.3), and so is every read after
# it. max_rows bounds the rows that ship, not what a broad walk prints until
# the deadline, nor how long each value is: this bounds what the reads keep.
READS_MAX_BYTES = 4 * 1024 * 1024
# How much of a streamed command's stderr is kept (the rest is drained).
_STDERR_MAX_BYTES = 64 * 1024
# A line that starts a varbind: "<numeric OID> = ...".
_VARBIND_START = re.compile(r"\.?[0-9]+(?:\.[0-9]+)* = ")
# A Hex-STRING continuation line: net-snmp breaks hex output after every 16
# bytes (snmp.conf hexOutputLength; hard-wired before 5.8).
_HEX_LINE = re.compile(r"(?:[0-9A-Fa-f]{2} )*[0-9A-Fa-f]{2} ?")
# A quoted string value, after its type: net-snmp escapes " and \ inside.
_QUOTED_VALUE = re.compile(r'(?:[A-Za-z][A-Za-z0-9-]*: )?"(.*)', re.DOTALL)
# A line that starts a varbind as the read commands print one (-On: the
# OID with its leading dot). Inside a quoted string, only such a line is
# taken for a varbind the string may hide (`1 = on` in a vendor's text is
# none).
_NUMERIC_VARBIND = re.compile(r"\.[0-9]+(?:\.[0-9]+)* = ")
# A quote no backslash escapes.
_UNESCAPED_QUOTE = re.compile(r'(?:^|[^\\])(?:\\\\)*"')
# What net-snmp escapes in a quoted string.
_ESCAPED = re.compile(r'\\(["\\])')
# The error of a read past READS_MAX_BYTES.
_OVER_BUDGET = "Output over the {} MB a device's reads may print per poll".format(
    READS_MAX_BYTES // 2**20
)
# The error of a read whose output cannot be split into varbinds for sure.
_AMBIGUOUS = (
    "A line inside a string reads as a varbind: the output cannot be read "
    "for sure"
)

# What became of one read in a reads job (_reads_answered).
_READ_DONE = "done"  # ran to an answer or an error: stamped
_READ_CUT = "cut"  # the deadline cut it after it started: new attempt time only
_READ_NOT_STARTED = "not_started"  # never started: schedule untouched


def snmp_metrics(targets, tick_started=None):
    """Poll SNMP targets and return metrics.

    Entry point called from agent.py as a special-case collector.
    Requires net-snmp CLI tools (snmpget, snmpbulkwalk).

    Args:
        targets: list of target dicts from sync_config["snmp_targets"]
        tick_started: time.monotonic() at the start of the agent's
            collection tick (see SNMPCollector._is_device_due); None: the
            current time

    Returns:
        dict with "devices" key, or None if snmpget is unavailable
    """
    if not shutil.which("snmpget"):
        log("snmpget not found in PATH, skipping SNMP polling", "error")
        return None

    if not targets:
        return None

    global _collector
    _collector = SNMPCollector(targets, tick_started)
    result = _collector.poll_all()

    if dry_run() and result and result.get("devices"):
        _print_diagnostics(result["devices"])

    return result


def forget_targets():
    """snmp_targets went empty: reconcile as a poll of no target would, so a
    poll still in flight is dropped rather than read as fresh if its device
    comes back (the agent does not call snmp_metrics with no targets)."""
    SNMPCollector([]).poll_all()


def _print_diagnostics(devices):
    """Print SNMP diagnostic table for dry-run mode."""
    print("")
    print("SNMP Targets:")
    for dev in devices:
        device_id = dev.get("device_id", "?")
        error = dev.get("error")
        if error:
            status = error.get("type", "ERROR").upper()
            if status == "TIMEOUT":
                status = "TIMEOUT ({}s)".format(SNMP_TIMEOUT)
            elif status == "AUTH_ERROR":
                status = "AUTH ERROR"
            print("  {}  -  -  {}".format(device_id[:40], status))
        else:
            sys_info = dev.get("system", {})
            sys_name = sys_info.get("sys_name", "-") or "-"
            ifaces = dev.get("interfaces", [])
            # log_safe: the device names itself, so a control character
            # could forge a line; and before start() made stdout escape what
            # it cannot encode (#273), a U+FFFD or CJK name made print()
            # raise on a Windows (cp1252) stdout, losing the dry run's result.
            print(
                "  {}  {}  {} interfaces  OK".format(
                    device_id[:20], log_safe(sys_name, 20), len(ifaces)
                )
            )
            for read_id, read in dev.get("reads", {}).items():
                print("    {}  {}".format(log_safe(read_id, 64), _read_summary(read)))
    print("")


def _read_summary(read):
    """What one read returned, for the dry-run table."""
    error = read.get("error")
    if error is not None:
        return "{}: {}".format(error["type"].upper(), log_safe(error["message"], 80))
    if "values" in read:
        values = read["values"]
        missing = sum(1 for value in values.values() if value is None)
        return "{} values, {} No Such".format(len(values), missing)
    return "{} rows{}".format(
        len(read["rows"]), " (truncated)" if read["truncated"] else ""
    )


def _bare_quotes(text):
    """A string value as the template reads send it: without the quotes at
    its ends, net-snmp's escapes kept."""
    return text.strip('"')


def _device_text(text):
    """A string value as the device holds it, for the poll: net-snmp's one
    pair of quotes off, its \\" and \\\\ undone (#363). A string printed with
    a DISPLAY-HINT carries neither: its quotes and backslashes are its own,
    unless it is quoted from end to end, which reads as net-snmp's pair."""
    if not text.startswith('"'):
        return text
    text = text[1:]
    closing = _UNESCAPED_QUOTE.search(text)
    if closing:
        if closing.end() < len(text):
            return '"' + text
        text = text[:-1]
    # No closing quote: the first line of a string with a newline.
    return _ESCAPED.sub(r"\1", text)


def _parse_snmp_line(line, clean=_bare_quotes):
    """Parse one line of SNMP CLI output, `clean` applied to a string value.

    Handles formats like:
      .1.3.6.1.2.1.1.5.0 = STRING: "EPSONCD1062"
      .1.3.6.1.2.1.31.1.1.1.18.1 = STRING:          (empty, with a hint)
      .1.3.6.1.2.1.2.2.1.10.1 = Counter32: 7010736
      .1.3.6.1.2.1.1.3.0 = Timeticks: (1491600) 4:08:36.00
      .1.3.6.1.2.1.2.2.1.8.1 = INTEGER: up(1)
      .1.3.6.1.4.1.2021.4.5.0 = INTEGER: 16313768 kB
      .1.3.6.1.4.1.2021.10.1.6.1 = Opaque: Float: 0.080000
      .1.3.6.1.2.1.31.1.1.1.6.1 = Wrong Type (should be Counter64): Counter32: 7
      .1.3.6.1.2.1.31.1.1.1.1 = No Such Object available ...
      .1.3.6.1.2.1.31.1.1.1.18.2 = No more variables left in this MIB View ...

    Returns:
        tuple (oid_str, value_str) or None.
        value_str is None for "No Such" responses, and only the number for a
        numeric type. None (no tuple) for the end of the MIB view, which
        carries no value.
    """
    line = line.strip()
    if not line or " = " not in line:
        return None

    oid_part, value_part = line.split(" = ", 1)
    oid_str = oid_part.strip().lstrip(".")
    value_part = value_part.strip()

    # net-snmp prints these in place of a typed value, so they START the value:
    # a STRING that merely mentions them (an ifAlias "No Such Port") is a value.
    if value_part.startswith("No Such"):
        return (oid_str, None)
    # endOfMibView: the line snmpbulkwalk prints when a walk reaches the end of
    # the device's MIB view. It only ends the walk. Read as "No Such", it made
    # _parse_table drop the 64-bit counters of every device whose view ends
    # with ifXTable (a restricted SNMPv3 view, typically), whose octet counters
    # then wrapped at 2^32 (#275).
    if value_part.startswith("No more variables"):
        return None

    # A device that answered with another type than its MIB declares: net-snmp
    # prints the value as the type it has after this. Kept rather than dropped
    # (#278): an ifTable counter that int() could not read shipped as 0.
    value_part = _WRONG_TYPE.sub("", value_part, count=1)

    # Strip the type prefix: "STRING: val", "Counter32: val", etc. An empty
    # string with a DISPLAY-HINT (a DisplayString on a host that loads MIBs)
    # prints as "STRING: ", which is "STRING:" once the line is stripped, and
    # shipped as the text "STRING:" (#277). Without a hint it prints '""'.
    type_str, sep, val = value_part.partition(": ")
    if not sep:
        if not value_part.endswith(":"):
            return (oid_str, clean(value_part))
        type_str, val = value_part[:-1], ""

    # Opaque-wrapped numbers: "Opaque: Float: 0.080000" (UCD-SNMP-MIB's
    # laLoadFloat), "Opaque: Counter64: 7".
    if type_str == "Opaque":
        inner_type, sep, inner_val = val.partition(": ")
        if sep:
            type_str, val = inner_type, inner_val

    if type_str in _NUMERIC_TYPES:
        # The number is the first word: on a host that loads MIBs the MIB's
        # UNITS follow it ("16313768 kB"), which the int() and float()
        # readers dropped (#278). -OU turns them off, but like -Oe below it
        # is a toggle snmp.conf overrides ("dontPrintUnits no").
        words = val.split(None, 1)
        val = words[0] if words else ""
        # Timeticks: (1491600) 4:08:36.00 -> extract raw value
        # INTEGER: up(1) -> "1". A host that loads MIBs (RHEL family,
        # snmp-mibs-downloader) labels enumerations, and the int() converters
        # dropped every interface's type and admin/oper status. -Oe asks for
        # the bare number, but it is a toggle applied BEFORE snmp.conf is
        # read, so "printNumericEnums no" there wins.
        if type_str in ("Timeticks", "INTEGER"):
            if "(" in val and ")" in val:
                val = val[val.index("(") + 1 : val.index(")")]
        return (oid_str, val)

    return (oid_str, clean(val.strip()))


def _is_ipv6(value):
    address, zoned, zone = value.partition("%")
    # A zone id ("fe80::1%eth0", which net-snmp reads with if_nametoindex)
    # only on a link-local address and in word characters: what the server's
    # rule (Resolv::IPv6 and IPAddr) accepts.
    if zoned and not (address.lower().startswith("fe80:") and _ZONE_ID.fullmatch(zone)):
        return False
    try:
        ipaddress.IPv6Address(address)
    except ValueError:
        return False
    return True


def _poll_address_ok(value):
    """Whether `value` is a device address the server's format rule accepts
    (see _WITH_PORT): what reaches snmpget is then an address, never a
    transport ("tcp:", "unix:/run/x.sock") or an option."""
    if not isinstance(value, str):
        return False
    bracketed = _BRACKETED_IPV6_WITH_PORT.fullmatch(value)
    if bracketed:
        return _is_ipv6(bracketed["address"]) and int(bracketed["port"]) <= 65535
    if _is_ipv6(value):
        return True
    with_port = _WITH_PORT.fullmatch(value)
    address, port = (
        (with_port["address"], with_port["port"]) if with_port else (value, None)
    )
    if port is not None and int(port) > 65535:
        return False
    try:
        ipaddress.IPv4Address(address)
        return True
    except ValueError:
        pass
    return is_hostname(address)


def _snmp_operand(ip, port):
    """The device as snmpget's operand, or None. The address must be one the
    server's format rule accepts, a port other than 161 an integer the
    address does not already carry (a bare IPv6 address gets brackets, or
    its port would read as one more group), and the operand must not read
    as a net-snmp transport ("tcp:1161", "unix:/run/x.sock")."""
    if not _poll_address_ok(ip):
        return None
    operand = ip
    if port != 161:
        if isinstance(port, bool) or not isinstance(port, int):
            return None
        if not 1 <= port <= 65535:
            return None
        if _is_ipv6(ip):
            operand = "[{}]:{}".format(ip, port)
        elif ":" in ip:
            return None
        else:
            operand = "{}:{}".format(ip, port)
    if ":" in operand and operand.split(":", 1)[0].lower() in _NETSNMP_TRANSPORTS:
        return None
    return operand


def _to_number(val):
    """A custom OID's value as an int, else a finite float, else None.

    inf and nan are refused: json.dumps writes them as Infinity and NaN,
    which a strict JSON parser rejects, and with them the WHOLE tick's
    payload (the mysql _to_float rule). net-snmp prints them for an Opaque
    float, and a device can return them as a string.
    """
    try:
        return int(val)
    except (TypeError, ValueError):
        pass
    try:
        number = float(val)
    except (TypeError, ValueError):
        return None
    return number if math.isfinite(number) else None


def _polling_key(target):
    """A digest of the POLLING_FIELDS present (an absent field and a null
    one poll differently): no second plaintext copy of the credentials.
    None, instead of raising, when the target cannot be serialized (a
    hostile nesting depth)."""
    try:
        blob = json.dumps(
            {f: target[f] for f in POLLING_FIELDS if f in target},
            sort_keys=True,
            default=str,
        )
    except (RecursionError, TypeError, ValueError):
        return None
    return hashlib.sha256(blob.encode()).hexdigest()


# One validated entry of a target's "reads". `definition` is what the read
# does (not `every`, which only decides when, like a device's interval): a
# changed definition is due at once (_due_reads).
_Read = namedtuple(
    "_Read",
    "id position kind oids entry columns max_rows every hex definition",
)


def _quoted(value):
    """A config value for an error message: a string's start, else only its
    type (str() of a hostile nesting raises RecursionError)."""
    if isinstance(value, str):
        return repr(value[:_VALUE_IN_ERROR_CHARS])
    return "a {}".format(type(value).__name__)


def _interval(target):
    """A device's interval in seconds, read as the agent reads its own
    (Agent._collection_interval): 60 for what is no number of seconds (a
    string, null, NaN, Infinity, 0 or less), and a day at most. Compared as
    sent, one that is no number failed every device of the round, and NaN or
    Infinity left its device never polled again (#416)."""
    interval = target.get("interval", 60)
    if isinstance(interval, bool) or not isinstance(interval, (int, float)):
        return 60
    # inf and nan are neither.
    return min(interval, 86400) if 0 < interval < float("inf") else 60


def _int_setting(entry, name, default, low, high):
    """(value, None) with an integer clamped to [low, high], the default
    when absent or null; (None, problem) for anything but an integer."""
    value = entry.get(name)
    if value is None:
        return default, None
    if isinstance(value, bool) or not isinstance(value, int):
        return None, "{} is not an integer: {}".format(name, _quoted(value))
    return min(max(value, low), high), None


def _parse_read(entry, read_id, position):
    """(_Read, None), or (None, why the read as sent cannot run)."""
    has_get = entry.get("get") is not None
    if has_get == (entry.get("walk") is not None):
        return None, "a read has exactly one of get and walk"
    every, problem = _int_setting(entry, "every", DEFAULT_EVERY, 0, MAX_EVERY)
    if problem:
        return None, problem
    hex_strings = entry.get("hex")
    if hex_strings is None:
        hex_strings = False
    elif not isinstance(hex_strings, bool):
        return None, "hex is not a boolean: {}".format(_quoted(hex_strings))
    if has_get:
        oids = entry["get"]
        if not isinstance(oids, list) or not 1 <= len(oids) <= MAX_GET_OIDS:
            return None, "get is not a list of 1 to {} OIDs".format(MAX_GET_OIDS)
        for oid in oids:
            if not (isinstance(oid, str) and _READ_OID.fullmatch(oid)):
                return None, "not a numeric OID: {}".format(_quoted(oid))
        # Asked once each: the values are keyed by OID.
        oids = tuple(dict.fromkeys(oids))
        definition = ("get", oids, hex_strings)
        return (
            _Read(
                read_id,
                position,
                "get",
                oids,
                None,
                (),
                None,
                every,
                hex_strings,
                definition,
            ),
            None,
        )
    walk = entry["walk"]
    if not (isinstance(walk, str) and _READ_ENTRY_OID.fullmatch(walk)):
        return None, "walk is not a numeric table entry OID: {}".format(_quoted(walk))
    columns = entry.get("columns")
    if not isinstance(columns, list) or not 1 <= len(columns) <= MAX_WALK_COLUMNS:
        return None, "columns is not a list of 1 to {} column numbers".format(
            MAX_WALK_COLUMNS
        )
    for column in columns:
        if (
            isinstance(column, bool)
            or not isinstance(column, int)
            or not 1 <= column <= MAX_SUB_ID
        ):
            return None, "not a column number: {}".format(_quoted(column))
    columns = tuple(dict.fromkeys(columns))
    max_rows, problem = _int_setting(
        entry, "max_rows", DEFAULT_MAX_ROWS, 1, MAX_ROWS_LIMIT
    )
    if problem:
        return None, problem
    definition = ("walk", walk, columns, max_rows, hex_strings)
    return (
        _Read(
            read_id,
            position,
            "walk",
            (),
            walk,
            columns,
            max_rows,
            every,
            hex_strings,
            definition,
        ),
        None,
    )


def _parse_reads(reads):
    """A target's "reads" as ([_Read], {id: (position, config error)}).

    Never raises on a malformed list (a hostile or truncated config): an
    entry that cannot be keyed (not an object, an id that is not a string
    of 1 to 64 characters) is skipped, a repeated id after its first, and
    every other entry that cannot run answers a config_error under its id,
    as does each one past the first MAX_READS.
    """
    if not isinstance(reads, list):
        return [], {}
    parsed, errors, seen = [], {}, set()
    for position, entry in enumerate(reads[:MAX_READS_SCANNED]):
        if not isinstance(entry, dict):
            continue
        read_id = entry.get("id")
        if not isinstance(read_id, str) or not 0 < len(read_id) <= READ_ID_MAX_CHARS:
            continue
        if read_id in seen:
            continue  # the first wins
        seen.add(read_id)
        if not _READ_ID.fullmatch(read_id):
            problem = "not a read id: {}".format(_quoted(read_id))
        elif position >= MAX_READS:
            problem = "more than {} reads".format(MAX_READS)
        else:
            read, problem = _parse_read(entry, read_id, position)
            if read is not None:
                parsed.append(read)
                continue
        errors[read_id] = (position, problem)
    return parsed, errors


def _read_error(error_type, message):
    """A read's error result: message redacted, capped at 500 characters."""
    return {"error": {"type": error_type, "message": scrub_message(message)}}


def _deadline_error(started):
    """The `deadline` error of a read the batch deadline kept from starting
    or cut short: not the device's fault, and the read stays due."""
    if started:
        message = "Cut at the end of the {}s SNMP batch".format(EXECUTOR_TIMEOUT)
    else:
        message = "Not started: less than {}s left of the {}s SNMP batch".format(
            SNMP_TIMEOUT, EXECUTOR_TIMEOUT
        )
    return _read_error("deadline", message)


def _with_read_options(base_args, read):
    """base_args for one read, its options BEFORE the "--" that ends
    _build_base_args' options: -Ih always, -Ox (octet strings as hex) when
    the read asks for it.

    -Ih turns DISPLAY-HINTs off, so a read prints the same on a host that
    loads MIBs as on one that loads none (measured on net-snmp 5.9.3 with
    IF-MIB and SNMPv2-MIB loaded): a string quoted and escaped (with a hint
    it is printed bare, newlines and all, so a line inside it reads as a
    varbind), an octet string as hex under -Ox (a hint wins over -Ox:
    ifPhysAddress printed 6:61:69:17:c2:6d)."""
    options = ["-Ih", "-Ox"] if read.hex else ["-Ih"]
    return base_args[:-2] + options + base_args[-2:]


def _clipped(timeout, deadline):
    """(timeout, on_timeout) for a read's command clipped to the batch
    deadline: a command the clip kills is a `deadline` error, not a
    `timeout`. None when the deadline has passed."""
    left = deadline - time.monotonic()
    if left <= 0:
        return None
    if left >= timeout:
        return timeout, None
    return left, _deadline_error(True)["error"]


def _run_read_cmd(cmd, args, timeout, deadline):
    """_run_snmp_cmd with its timeout clipped to the batch deadline."""
    clip = _clipped(timeout, deadline)
    if clip is None:
        return None, _deadline_error(True)["error"]
    timeout, on_timeout = clip
    if on_timeout is None:
        return _run_snmp_cmd(cmd, args, timeout)
    return _run_snmp_cmd(cmd, args, timeout, on_timeout=on_timeout)


def _closes_quote(text):
    """Whether `text` ends a quoted net-snmp string: a closing quote that no
    backslash escapes (net-snmp prints " as \\" and \\ as \\\\ inside)."""
    if not text.endswith('"'):
        return False
    body = text[:-1]
    return (len(body) - len(body.rstrip("\\"))) % 2 == 0


class _Varbinds:
    """Groups a read's output lines into whole varbinds, fed line by line.

    A Hex-STRING net-snmp broke after every 16 bytes is joined back (design
    2.4: the whole value, as hex pairs). A quoted string's continuation
    lines (net-snmp prints a newline as it is) are dropped, its first line
    kept (design 2.4). A string printed with a DISPLAY-HINT has no quotes
    of its own, so one that starts with a quote it does not close (an
    ifAlias `"uplink`) reads like a quoted string still open, and the real
    varbinds after it like its continuation; a quoted string can also carry
    a line forged to read as a varbind. Nothing tells the two apart, so a
    line inside a string that reads as a varbind makes the output
    `ambiguous`: the read is an error, never a short or forged answer.
    """

    def __init__(self):
        self._pending = None
        self._hex = False
        self._in_quote = False
        self.ambiguous = False
        self.started = False  # whether the last line fed starts a varbind

    def feed(self, line):
        """The varbinds `line` completes: [] or [the previous one]."""
        self.started = False
        if self._in_quote:
            if _NUMERIC_VARBIND.match(line):
                self.ambiguous = True
            self._in_quote = not _closes_quote(line)
            return []
        if self._hex and _HEX_LINE.fullmatch(line):
            if not self._pending.endswith(" "):
                self._pending += " "
            self._pending += line
            return []
        done = self.flush()
        if _VARBIND_START.match(line):
            value = _WRONG_TYPE.sub("", line.split(" = ", 1)[1], count=1)
            self._hex = value.startswith("Hex-STRING: ")
            quoted = _QUOTED_VALUE.fullmatch(value)
            # Open only while no unescaped quote follows the opening one: a
            # hinted value with one (`"DMZ" uplink`) is no quoted string.
            self._in_quote = quoted is not None and not _UNESCAPED_QUOTE.search(
                quoted.group(1)
            )
            self._pending = line
            self.started = True
        return done

    def flush(self):
        """The varbind still pending, at the end of the output."""
        done = [] if self._pending is None else [self._pending]
        self._pending = None
        self._hex = False
        return done


def _varbinds(stdout):
    """A read's whole output as (complete varbind lines, ambiguous): see
    _Varbinds."""
    grouper = _Varbinds()
    varbinds = []
    # On "\n" only, as a walk reads its lines: str.splitlines() also splits
    # on \x0c, \x1c-\x1e and U+2028 inside a value.
    for line in stdout.split("\n"):
        varbinds.extend(grouper.feed(line.rstrip("\r")))
    varbinds.extend(grouper.flush())
    return varbinds, grouper.ambiguous


def _poll_answers(stdout):
    """The device poll's output, parsed varbind by varbind (_parse_snmp_line,
    a string as the device holds it): a Hex-STRING net-snmp broke is whole,
    and a string's lines after its first are no varbinds of their own
    (#362). The poll keeps the DISPLAY-HINTs (the reads turn them off with
    -Ih), so where a line inside a string reads as a varbind the string may
    be a hinted one that opens a quote it never closes (an ifAlias
    `"uplink`) and the varbinds after it real: the output is then read line
    by line, which loses none of them."""
    varbinds, ambiguous = _varbinds(stdout)
    if ambiguous:
        lines = stdout.splitlines()
    else:
        lines = [varbind.splitlines()[0] for varbind in varbinds]
    parsed = (_parse_snmp_line(line, _device_text) for line in lines)
    return [answer for answer in parsed if answer]


def _port_names(stdout):
    """An ifXTable walk's ifName cells, {oid: name}, each as the poll has
    always sent it: the last line that reads as the cell, one inside another
    string included, the quotes at its ends off and net-snmp's escapes kept.
    The server follows a port by its name, so another spelling of it is
    another port there: it is changed on that side first."""
    lines = (line.strip().lstrip(".") for line in stdout.splitlines())
    parsed = (_parse_snmp_line(line) for line in lines if line.startswith(_IF_NAME))
    return {oid: name for oid, name in filter(None, parsed) if name is not None}


def _index_key(index):
    """A row index in walk order: OIDs compare sub-id by sub-id."""
    return tuple(int(part) for part in index.split("."))


def _walk_column(args, column_oid, deadline, stop, budget=None):
    """One column's snmpbulkwalk, read as it prints, as (cells, repeated,
    stopped, error): {index: raw value} in walk order, {indexes printed more
    than once} (a forged continuation line: nothing tells which is real),
    whether `stop(index, cells)` ended the walk at a cell it did not keep,
    and the error. A No Such line (the walk of a subtree the device does
    not implement) and a line outside the column carry no cell. `budget`:
    see _stream_snmp_cmd."""
    clip = _clipped(SNMP_TIMEOUT * 3 + 5, deadline)
    if clip is None:
        return None, None, False, _deadline_error(True)["error"]
    prefix = column_oid + "."
    cells, repeated, state = {}, set(), {"stopped": False}

    def cell(varbind):
        # A varbind's OID is dotted numbers (_VARBIND_START), so is its
        # index past the column's prefix. (None, None): no cell.
        parsed = _parse_snmp_line(varbind)
        if not parsed or parsed[1] is None or not parsed[0].startswith(prefix):
            return None, None
        return parsed[0][len(prefix) :], parsed[1]

    def take(varbind):
        index, value = cell(varbind)
        if index is None:
            return
        if index in cells:
            repeated.add(index)
        else:
            cells[index] = value

    grouper = _Varbinds()

    def on_line(line):
        for varbind in grouper.feed(line):
            take(varbind)
        if grouper.ambiguous:
            return True  # an error whatever follows: the walk ends
        if grouper.started:
            # Decided on the varbind's first line: its index is known
            # there, and a device that stalls after the row past max_rows
            # has said enough for a truncated table.
            index, _ = cell(line)
            if index is not None and stop(index, cells):
                state["stopped"] = True
                return True
        return False

    timeout, on_timeout = clip
    error = _stream_snmp_cmd(
        "snmpbulkwalk", args + [column_oid], timeout, on_line, on_timeout,
        budget,
    )
    if not error and grouper.ambiguous:
        # Whether it stopped or not: what the string hid may have been rows.
        error = {"type": "snmp_error", "message": _AMBIGUOUS}
    if error:
        return None, None, False, error
    if not state["stopped"]:
        for varbind in grouper.flush():
            take(varbind)
    return cells, repeated, state["stopped"], None


def _executor_timeout(device_id):
    """The entry for a poll the batch deadline cut off. The server records
    it without counting it as a device failure."""
    log("SNMP executor timeout for device {}".format(device_id), "error")
    return {
        "device_id": device_id,
        "error": {
            "type": "timeout",
            "message": "Executor timeout after {}s".format(EXECUTOR_TIMEOUT),
        },
    }


def _read_poll(device_id, future):
    """A finished poll's device dict, or an error if the poll raised."""
    try:
        return future.result()
    except Exception as e:
        log("SNMP error for device {}: {}".format(device_id, e), "error")
        return {
            "device_id": device_id,
            "error": {"type": "unknown", "message": str(e)},
        }


class _Ticket:
    """Lets a submitted poll run only once submit() has returned its future.
    submit() queues the work BEFORE starting a thread; when the start then
    fails (a pids limit), an idle worker could still run a poll that nothing
    tracks, whose answer is lost and whose device gets polled again."""

    def __init__(self):
        self.accepted = False
        self._decided = threading.Event()

    def decide(self, accepted):
        self.accepted = accepted
        self._decided.set()

    def wait(self):
        self._decided.wait()
        return self.accepted


def _late(result):
    """A poll answered after its batch, without its counters: the server
    stamps them with this tick's time, a tick or more after they were read,
    which would skew every rate computed across them. Nor reads (a late poll
    never runs them, and the contract strips them there): they stay due."""
    return {
        k: v
        for k, v in result.items()
        if k not in ("interface_metrics", "custom_metrics", "reads")
    }


def _stuck(device_id):
    """A COUNTED failure (unlike an executor timeout) for a device whose poll
    has been running past IN_FLIGHT_LIMIT, so it can reach unreachable."""
    return {
        "device_id": device_id,
        "error": {
            "type": "timeout",
            "message": "SNMP poll still running after {}s".format(
                IN_FLIGHT_LIMIT
            ),
        },
    }


def _ansi_codec():
    """The codec a line that is not UTF-8 is read with: on Windows the ANSI
    code page the agent decoded everything with before (cp1250, cp1251,
    cp932... not only cp1252), elsewhere cp1252, the common superset of
    latin-1 for printable text. A UTF-8 or unknown preferred codec falls
    back to cp1252: it is what the line just failed to be."""
    if sys.platform == "win32":
        preferred = locale.getpreferredencoding(False)
        try:
            if codecs.lookup(preferred).name != "utf-8":
                return preferred
        except LookupError:
            pass
    return "cp1252"


_FALLBACK_CODEC = _ansi_codec()


def _decode_output(data):
    """The CLI's output bytes as text, each line UTF-8 when it is, else the
    Windows ANSI code page (cp1252 elsewhere, see _ansi_codec).

    Never the agent's locale codec, strictly: with a DISPLAY-HINT (a host
    that loads MIBs) net-snmp copies a DisplayString's bytes as they are, so
    one latin-1 sysDescr byte raised UnicodeDecodeError and failed the
    device's poll, and one in an ifAlias dropped the ifXTable walk without a
    word. Line by line, not UTF-8 with replacement: on Windows the locale
    codec was the ANSI code page, which read a latin-1 or cp1252 name right,
    and a U+FFFD there would rename the port once and lose its characters.
    errors="replace" only for the bytes that codec leaves undefined.
    """
    return "".join(_decode_line(line) for line in data.splitlines(keepends=True))


def _decode_line(line):
    try:
        return line.decode("utf-8")
    except UnicodeDecodeError:
        return line.decode(_FALLBACK_CODEC, errors="replace")


def _failure(stderr):
    """The error of a command that exited non-zero, from its stderr bytes:
    timeout, auth_error or snmp_error."""
    stderr = _decode_output(stderr).strip()
    lower = stderr.lower()
    if "timeout" in lower or "no response" in lower:
        return {"type": "timeout", "message": stderr}
    if "auth" in lower or "usm" in lower or "unknown user" in lower:
        return {"type": "auth_error", "message": stderr}
    return {"type": "snmp_error", "message": stderr}


def _run_snmp_cmd(cmd, args, timeout, on_timeout=None):
    """Run an SNMP CLI command and return (stdout, error_dict_or_None).

    Classifies errors into timeout, auth_error, snmp_error, or unknown;
    `on_timeout`, when given, is the error of a command `timeout` killed.
    """
    try:
        result = subprocess.run(
            [cmd] + args,
            capture_output=True,
            timeout=timeout,
            env=get_clean_env(),
        )
        if result.returncode != 0:
            return None, _failure(result.stderr)
        return _decode_output(result.stdout), None
    except subprocess.TimeoutExpired:
        if on_timeout is not None:
            return None, on_timeout
        return None, {
            "type": "timeout",
            "message": "Command timed out after {}s".format(timeout),
        }
    except Exception as e:
        return None, {"type": "unknown", "message": str(e)}


def _stream_snmp_cmd(cmd, args, timeout, on_line, on_timeout=None, budget=None):
    """_run_snmp_cmd for a command read as it prints: each stdout line,
    decoded, goes to `on_line`, which returns True to end the command there
    (what was read is then the whole answer). Returns the error, or None.

    `budget` ({"left": bytes}, shared by a device's reads, which it bounds
    together: _run_reads) is what the command may print, READS_MAX_BYTES when
    None; what it printed is taken off it. Output past it is an snmp_error,
    never a short answer, and no line is read past it. Classified like
    _run_snmp_cmd otherwise.
    """
    if budget is None:
        budget = {"left": READS_MAX_BYTES}
    try:
        proc = subprocess.Popen(
            [cmd] + args,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=get_clean_env(),
        )
    except Exception as e:
        return {"type": "unknown", "message": str(e)}
    outcome = {}
    stderr = []

    limit = budget["left"]

    def read_stdout():
        size = 0
        try:
            while True:
                line = proc.stdout.readline(limit + 1 - size)
                if not line:
                    return  # the command's own end: never killed
                size += len(line)
                budget["left"] = max(0, limit - size)
                if size > limit:
                    outcome["over"] = True
                    break
                if on_line(_decode_line(line).rstrip("\r\n")):
                    outcome["stopped"] = True
                    break
        except Exception as e:
            outcome["error"] = e
        # Ended here: the rest of the walk is not needed (or not wanted).
        proc.kill()

    def read_stderr():
        stderr.append(proc.stderr.read(_STDERR_MAX_BYTES))
        while proc.stderr.read(_STDERR_MAX_BYTES):
            pass  # drained, so a chatty command never blocks on it

    readers = [
        threading.Thread(target=read_stdout, daemon=True),
        threading.Thread(target=read_stderr, daemon=True),
    ]
    started = []
    try:
        for reader in readers:
            reader.start()
            started.append(reader)
    except Exception as e:
        # Out of threads (a pids limit): the command is not left running,
        # nor blocked on a pipe nobody reads.
        proc.kill()
        proc.wait()
        for reader in started:
            reader.join()
        proc.stdout.close()
        proc.stderr.close()
        return {"type": "unknown", "message": str(e)}
    timed_out = False
    try:
        proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        proc.kill()
        proc.wait()
    for reader in readers:
        reader.join()
    proc.stdout.close()
    proc.stderr.close()
    if "error" in outcome:
        return {"type": "unknown", "message": str(outcome["error"])}
    if "over" in outcome:
        return {
            "type": "snmp_error",
            "message": _OVER_BUDGET,
        }
    if "stopped" in outcome:
        return None
    if timed_out:
        if on_timeout is not None:
            return on_timeout
        return {
            "type": "timeout",
            "message": "Command timed out after {}s".format(timeout),
        }
    if proc.returncode != 0:
        return _failure(b"".join(stderr))
    return None


class SNMPCollector:
    """Polls SNMP devices using net-snmp CLI tools.

    Manages per-device interval tracking and concurrent polling
    via ThreadPoolExecutor.

    A device that is not due is reported by replaying its last SUCCESSFUL
    result, marked "cached": true. A failed poll evicts that result: the
    server resets a device's failure streak on every success it receives,
    so replaying one between failed polls kept an outage from ever reaching
    unreachable (#161). After a failure, a not-due tick reports nothing but
    the answer of a poll kept in flight, once it finishes.
    """

    def __init__(self, targets, tick_started=None):
        self.targets = targets
        self.tick_started = tick_started
        if not hasattr(SNMPCollector, "_last_poll_times"):
            SNMPCollector._last_poll_times = {}
        if not hasattr(SNMPCollector, "_last_results"):
            SNMPCollector._last_results = {}
        if not hasattr(SNMPCollector, "_polling_keys"):
            SNMPCollector._polling_keys = {}
        if not hasattr(SNMPCollector, "_in_flight"):
            SNMPCollector._in_flight = {}
        # device_id -> {read id: (definition, due stamp, attempt time)}
        if not hasattr(SNMPCollector, "_read_state"):
            SNMPCollector._read_state = {}

    def poll_all(self):
        """Poll all due SNMP targets concurrently.

        Returns:
            dict: {"devices": [device_dict, ...]}
        """
        # Prune stale state. A removed device's poll still in flight stays
        # there until it ends (below): forgotten, a re-added device would be
        # polled again on top of it. Its key is cleared for good, so its
        # answer is dropped even if the device is re-added unchanged first.
        current_ids = {t["device_id"] for t in self.targets}
        known_ids = set(SNMPCollector._last_poll_times) | set(
            SNMPCollector._polling_keys
        )
        for device_id in known_ids - current_ids:
            SNMPCollector._last_poll_times.pop(device_id, None)
            SNMPCollector._last_results.pop(device_id, None)
            SNMPCollector._polling_keys.pop(device_id, None)
        for device_id in set(SNMPCollector._read_state) - current_ids:
            SNMPCollector._read_state.pop(device_id, None)
        for device_id in set(SNMPCollector._in_flight) - current_ids:
            future, _, started, stuck = SNMPCollector._in_flight[device_id]
            SNMPCollector._in_flight[device_id] = (future, None, started, stuck)

        # A device whose POLLING_FIELDS changed loses its poll time: due at
        # once (or as soon as a poll of the old target still in flight ends),
        # its old answer is replaced or evicted by that poll instead of
        # replayed until its interval runs out. A target whose key cannot be
        # computed is never replayed: its old answer may be another target's.
        for target in self.targets:
            device_id = target["device_id"]
            key = _polling_key(target)
            if key is None:
                SNMPCollector._last_results.pop(device_id, None)
            elif SNMPCollector._polling_keys.get(device_id, key) != key:
                SNMPCollector._last_poll_times.pop(device_id, None)
                # Another target: its reads' schedule was the old one's.
                SNMPCollector._read_state.pop(device_id, None)
            SNMPCollector._polling_keys[device_id] = key

        # A poll still running when its batch ended (below) is reported once
        # it has finished, on a later tick, unless its target changed or went
        # away since. Until then its device is not polled again: never two
        # polls against one device.
        devices = []
        busy_ids = set()
        for device_id, (future, key, started, stuck) in list(
            SNMPCollector._in_flight.items()
        ):
            if not future.done():
                busy_ids.add(device_id)
                if (
                    device_id in current_ids
                    and self._tick_time() - started >= IN_FLIGHT_LIMIT
                ):
                    self._report(devices, device_id, _stuck(device_id))
                    SNMPCollector._in_flight[device_id] = (
                        future, key, started, True
                    )
                continue
            del SNMPCollector._in_flight[device_id]
            current = SNMPCollector._polling_keys.get(device_id)
            if key is None or key != current or stuck:
                # A removed target's answer (its key is cleared), the old
                # target's, or one reported stuck meanwhile, whose success
                # would clear the failures reported for it: dropped, and the
                # device is polled afresh.
                SNMPCollector._last_poll_times.pop(device_id, None)
                continue
            busy_ids.add(device_id)
            late = _late(_read_poll(device_id, future))
            self._report(devices, device_id, late)

        # Oldest poll first: a device cut off before its poll started is
        # left unstamped (below), so it goes ahead of every device polled
        # since instead of being cut off again.
        due_targets = sorted(
            (
                t
                for t in self.targets
                if t["device_id"] not in busy_ids and self._is_device_due(t)
            ),
            key=lambda t: SNMPCollector._last_poll_times.get(
                t["device_id"], float("-inf")
            ),
        )
        no_replay_ids = busy_ids | {t["device_id"] for t in due_targets}

        if not due_targets:
            return {"devices": devices + self._replay_cached(no_replay_ids)}

        workers = min(len(due_targets), MAX_WORKERS)
        batch_deadline = time.monotonic() + EXECUTOR_TIMEOUT
        # Stamped with the agent tick's start (see _is_device_due). Before
        # #161 a poll was stamped when it FINISHED, so a ~10s timed-out poll
        # left the device 50s old on the next 60s tick: not due, polled
        # every OTHER tick.
        stamp = self._tick_time()

        try:
            executor = ThreadPoolExecutor(max_workers=workers)
            try:
                futures = {}
                for target in due_targets:
                    ticket = None
                    accepted = False
                    try:
                        ticket = _Ticket()
                        future = executor.submit(
                            self._poll_accepted, target, ticket
                        )
                        futures[future] = target
                        accepted = True  # only once it is tracked
                    except Exception as e:
                        # Out of threads (a pids limit) or memory: the rest
                        # stay unstamped, due next tick, and the polls
                        # already submitted are still read below.
                        log("SNMP submit failed: {}".format(e), "error")
                        break
                    finally:
                        # Whatever was raised: an undecided ticket would hold
                        # its worker, and the agent's exit, forever.
                        if ticket is not None:
                            ticket.decide(accepted)

                # Each poll is read as it finishes, and a device whose poll
                # answered gets its due reads submitted at once: queued behind
                # every poll already submitted, so no read delays another
                # device's interfaces, and a slow device never holds back the
                # reads of one that answered early.
                polls = dict(futures)  # still pending
                # reads jobs still pending -> (target, answer, due, started)
                jobs = {}
                answers = {}  # poll future -> [result, {read id: (pos, res)}]
                while polls or jobs:
                    # Polls are waited on until the deadline; the reads,
                    # whose commands it kills, a moment more.
                    limit = batch_deadline + (0 if polls else READS_GRACE)
                    left = limit - time.monotonic()
                    if left <= 0:
                        break
                    done, _ = wait(
                        list(polls) + list(jobs),
                        timeout=left,
                        return_when=FIRST_COMPLETED,
                    )
                    if not done:
                        break
                    for future in [f for f in list(polls) + list(jobs) if f in done]:
                        if future in polls:
                            target = polls.pop(future)
                            answers[future] = self._poll_answered(
                                executor,
                                jobs,
                                target,
                                future,
                                batch_deadline,
                                stamp,
                            )
                        else:
                            target, answer, due, _ = jobs.pop(future)
                            self._reads_answered(target, answer, due, future, stamp)

                # Past the deadline, only a finished poll is read: waiting
                # 0.1s more on each pending one stretched a big batch past
                # the watchdog.
                for future, target in polls.items():
                    device_id = target["device_id"]
                    if future.cancel():
                        # Still queued: it never runs. Left unstamped, the
                        # device stays due and goes ahead of every device
                        # polled since.
                        answers[future] = None
                    elif future.done():
                        answers[future] = self._poll_answered(
                            executor, jobs, target, future, batch_deadline, stamp
                        )
                    else:
                        # Already running: it cannot be stopped, and its
                        # answer is reported once it finishes. Dropped, the
                        # answer of a device that always finished just past
                        # the deadline was never counted (the server does not
                        # count an executor timeout): it never reached
                        # unreachable.
                        SNMPCollector._in_flight[device_id] = (
                            future,
                            SNMPCollector._polling_keys.get(device_id),
                            stamp,
                            False,  # reported stuck
                        )
                        SNMPCollector._last_poll_times[device_id] = stamp
                        answers[future] = [_executor_timeout(device_id), {}]

                if jobs:
                    wait(
                        list(jobs),
                        timeout=max(
                            0.0, batch_deadline + READS_GRACE - time.monotonic()
                        ),
                    )
                for job, (target, answer, due, started) in jobs.items():
                    # cancel() first: a job that ends between a done() and a
                    # failed cancel() is read, not taken for one still running.
                    if not job.done() and job.cancel():
                        # Still queued behind polls that outlived the
                        # deadline: it never runs, and nothing ran against
                        # the device, which is not kept busy for it.
                        for read in due:
                            answer[1][read.id] = (read.position, _deadline_error(False))
                    elif job.done():
                        self._reads_answered(target, answer, due, job, stamp)
                    else:
                        self._reads_abandoned(target, answer, due, job, started, stamp)

                for future, target in futures.items():
                    device_id = target["device_id"]
                    answer = answers[future]
                    if answer is None:
                        self._report(devices, device_id, _executor_timeout(device_id))
                        continue
                    result, reads = answer
                    if reads:
                        result["reads"] = {
                            read_id: read_result
                            for read_id, (_, read_result) in sorted(
                                reads.items(), key=lambda item: item[1][0]
                            )
                        }
                    self._report(devices, device_id, result)
            finally:
                # Never waits on a running poll.
                executor.shutdown(wait=False)
        except Exception as e:
            log("SNMP ThreadPoolExecutor error: {}".format(e), "error")

        devices.extend(self._replay_cached(no_replay_ids))

        return {"devices": devices}

    def _poll_answered(self, executor, jobs, target, future, deadline, stamp):
        """A finished poll as [result, {read id: (position, result)}],
        stamped. When it succeeded, its target's config errors are answered
        and its due reads submitted (into `jobs`), or answered `deadline`
        when less than SNMP_TIMEOUT is left of the batch."""
        device_id = target["device_id"]
        result = _read_poll(device_id, future)
        SNMPCollector._last_poll_times[device_id] = stamp
        answer = [result, {}]
        if result.get("error") is not None:
            return answer  # no read is attempted after a failed poll
        reads, errors = _parse_reads(target.get("reads"))
        for read_id, (position, problem) in errors.items():
            answer[1][read_id] = (position, _read_error("config_error", problem))
        due = self._due_reads(device_id, reads)
        if not due:
            return answer
        if deadline - time.monotonic() < SNMP_TIMEOUT:
            for read in due:
                answer[1][read.id] = (read.position, _deadline_error(False))
            return answer
        ticket = None
        accepted = False
        started = []  # (read id, attempt time) as the job starts each read
        try:
            ticket = _Ticket()
            job = executor.submit(
                self._reads_accepted, target, ticket, due, deadline, started
            )
            jobs[job] = (target, answer, due, started)
            accepted = True
        except Exception as e:
            # Out of threads or memory: not started, so not stamped.
            log("SNMP reads submit failed: {}".format(e), "error")
            for read in due:
                answer[1][read.id] = (
                    read.position,
                    _read_error("unknown", "Not started: {}".format(e)),
                )
        finally:
            if ticket is not None:
                ticket.decide(accepted)
        return answer

    def _due_reads(self, device_id, reads):
        """The reads due this poll, in the order they run: detect.* first
        (in list order), then the others by last attempt, never attempted
        first, list order on ties. A detect.* read the deadline cut last
        time (attempted, no stamp) goes by its attempt like the others:
        first, a slow one would take every poll's time from them. A read is due once `every` seconds have
        passed since its due stamp (the tick start of its last attempt that
        the deadline did not cut), at once when never stamped or when its
        definition changed. Forgets the reads no longer listed."""
        state = SNMPCollector._read_state.setdefault(device_id, {})
        listed = {read.id for read in reads}
        for read_id in [r for r in state if r not in listed]:
            del state[read_id]
        now = self._tick_time()
        due = []
        for read in reads:
            definition, stamp, attempt = state.get(read.id, (None, None, None))
            if definition != read.definition:
                stamp, attempt = None, None
            if stamp is None or now - stamp >= read.every:
                due.append((read, attempt, attempt is not None and stamp is None))

        def order(item):
            read, attempt, cut = item
            if read.id.split(".", 1)[0] == "detect" and not cut:
                return (0, 0.0, read.position)
            return (1, float("-inf") if attempt is None else attempt, read.position)

        return [read for read, _, _ in sorted(due, key=order)]

    def _reads_accepted(self, target, ticket, due, deadline, started):
        """Run `due` unless the job's submit() failed (see _Ticket)."""
        if not ticket.wait():
            return None
        return self._run_reads(target, due, deadline, started)

    def _run_reads(self, target, due, deadline, started):
        """Run a device's due reads one after the other (one command at a
        time against the device). Runs in a worker thread and touches no
        shared state but `started`, which it only appends to (read id and
        attempt time, before each read runs: what an abandoned job had
        started, _reads_abandoned): returns [(read, result, outcome, attempt
        time)], which the batch applies (_reads_answered)."""
        # The poll just built them from this same target.
        base_args = self._build_base_args(target)[0]
        outcomes = []
        budget = {"left": READS_MAX_BYTES}  # all the reads together
        for read in due:
            if deadline - time.monotonic() < SNMP_TIMEOUT:
                outcomes.append((read, _deadline_error(False), _READ_NOT_STARTED, None))
                continue
            attempt = time.monotonic()
            started.append((read.id, attempt))
            result = self._run_read(base_args, read, deadline, budget)
            error = result.get("error")
            if error is not None:
                log(
                    "SNMP read {} failed for {}: {}".format(
                        read.id,
                        target["device_id"],
                        log_safe(error["message"]),
                    ),
                    "debug",
                )
            cut = error is not None and error["type"] == "deadline"
            outcomes.append((read, result, _READ_CUT if cut else _READ_DONE, attempt))
        return outcomes

    def _run_read(self, base_args, read, deadline, budget=None):
        """One read's result (design section 2.3): a `get`'s values keyed by
        the OIDs as sent (null: No Such), a `walk`'s rows keyed by index then
        column, or an error. A partial walk is an error, never a short
        table."""
        args = _with_read_options(base_args, read)
        if read.kind == "get":
            stdout, error = _run_read_cmd(
                "snmpget", args + list(read.oids), SNMP_TIMEOUT + 5, deadline
            )
            if error:
                return _read_error(error["type"], error["message"])
            if budget is not None:
                # In bytes, as a walk counts (at least what it printed).
                size = len(stdout.encode("utf-8", errors="replace"))
                if size > budget["left"]:
                    budget["left"] = 0
                    return _read_error("snmp_error", _OVER_BUDGET)
                budget["left"] -= size
            varbinds, ambiguous = _varbinds(stdout)
            if ambiguous:
                return _read_error("snmp_error", _AMBIGUOUS)
            answers = {}
            for parsed in map(_parse_snmp_line, varbinds):
                if parsed:
                    answers.setdefault(parsed[0], []).append(parsed[1])
            # An OID answered more than once (a multi-line string carried a
            # line that reads as its answer) is left out, as is one never
            # answered.
            return {
                "values": {
                    oid: answers[oid][0]
                    for oid in read.oids
                    if len(answers.get(oid, ())) == 1
                }
            }

        rows, truncated, last = {}, False, None

        def first_column(index, cells):
            # max_rows + 1 indexes decide `truncated`: the walk stops there
            # (design 2.3), so a table too big to walk in time is still
            # read, truncated, never a timeout.
            return index not in cells and len(cells) >= read.max_rows

        def later_column(index, cells):
            # Only the rows the first column kept are filled.
            return last is None or _index_key(index) > last

        for position, column in enumerate(read.columns):
            column_oid = "{}.{}".format(read.entry, column)
            cells, repeated, stopped, error = _walk_column(
                args,
                column_oid,
                deadline,
                first_column if position == 0 else later_column,
                budget,
            )
            if error:
                return _read_error(error["type"], error["message"])
            if position == 0:
                # The first column fixes the row set, in walk order.
                truncated = stopped
                rows = {index: {} for index in cells}
                last = max(map(_index_key, rows), default=None)
            for index, value in cells.items():
                if index in rows and index not in repeated:
                    rows[index][str(column)] = value
        return {"rows": rows, "truncated": truncated}

    def _reads_answered(self, target, answer, due, job, stamp):
        """Apply a finished reads job: its results into the answer, its
        outcomes into the device's read schedule (main thread only)."""
        device_id = target["device_id"]
        try:
            outcomes = job.result()
        except Exception as e:
            # Not stamped: due again on the next poll.
            log("SNMP reads error for device {}: {}".format(device_id, e), "error")
            outcomes = [
                (read, _read_error("unknown", str(e)), _READ_NOT_STARTED, None)
                for read in due
            ]
        state = SNMPCollector._read_state.setdefault(device_id, {})
        for read, result, outcome, attempt in outcomes:
            answer[1][read.id] = (read.position, result)
            if outcome == _READ_NOT_STARTED:
                continue  # keeps its attempt time and its place
            # Cut by the deadline: a new attempt time (it goes behind the
            # others next poll, so it cannot starve them) and no due stamp
            # (design 2.5), which is how _due_reads knows it was cut.
            new_stamp = stamp if outcome == _READ_DONE else None
            state[read.id] = (read.definition, new_stamp, attempt)

    def _reads_abandoned(self, target, answer, due, job, started, stamp):
        """A reads job still running past the deadline and its grace: its
        command outlived the kill (an snmpbulkwalk in uninterruptible sleep).
        Every read it held answers `deadline`, none is stamped, and the job
        is kept in flight with no polling key: the device is not polled
        while it runs, then polled afresh, never two commands against it.
        A read the job had started takes its attempt time, as one the
        deadline cut (it goes behind the others next poll, so one that hangs
        cannot starve them); one it had not started keeps its schedule."""
        device_id = target["device_id"]
        log("SNMP reads still running for device {}".format(device_id), "error")
        state = SNMPCollector._read_state.setdefault(device_id, {})
        attempts = dict(list(started))
        for read in due:
            if read.id in attempts:
                answer[1][read.id] = (read.position, _deadline_error(True))
                state[read.id] = (read.definition, None, attempts[read.id])
            else:
                answer[1][read.id] = (read.position, _deadline_error(False))
        SNMPCollector._in_flight[device_id] = (job, None, stamp, False)

    def _poll_accepted(self, target, ticket):
        """Poll `target` unless its submit() failed (see _Ticket)."""
        if not ticket.wait():
            return None
        return self._poll_device(target)

    def _report(self, devices, device_id, result):
        """Add a poll's outcome to this tick's devices. A success is cached
        for replay; anything else evicts the device's cached success."""
        devices.append(result)
        if result.get("error") is None:
            # Never replayed with its reads: a replay is not an answer, and
            # the server would date them with the replay's tick.
            SNMPCollector._last_results[device_id] = {
                k: v for k, v in result.items() if k != "reads"
            }
        else:
            SNMPCollector._last_results.pop(device_id, None)

    def _replay_cached(self, no_replay_ids):
        """Cached last successes of the devices not due this tick. A device
        polled this tick, or with a poll in flight, is never replayed.

        Copies marked "cached": true, so the server can tell a replay from
        an answer and the marker never reaches the cache itself.
        """
        return [
            dict(SNMPCollector._last_results[t["device_id"]], cached=True)
            for t in self.targets
            if t["device_id"] not in no_replay_ids
            and t["device_id"] in SNMPCollector._last_results
        ]

    def _tick_time(self):
        """The agent tick's start when known, else the current time."""
        if self.tick_started is not None:
            return self.tick_started
        return time.monotonic()

    def _is_device_due(self, target):
        """Check if a device is due for polling based on its interval.

        Polls are stamped with, and compared against, the START of the
        agent's tick, so a device is never polled on two ticks closer than
        its interval while its POLLING_FIELDS are unchanged. Tick starts are at least one collection interval
        apart: a device whose interval equals the agent's is due every tick
        however long the collectors before SNMP took, and one between two
        ticks waits for the later. A device never polled is due at once.
        """
        last_poll = SNMPCollector._last_poll_times.get(target["device_id"])
        if last_poll is None:
            return True
        return self._tick_time() - last_poll >= _interval(target)

    def _build_base_args(self, target):
        """Build CLI args for SNMP version and authentication.

        Returns:
            tuple: (args_list, error_dict_or_None)
        """
        version = target.get("version", "v2c")
        ip = target.get("ip", "127.0.0.1")
        port = target.get("port", 161)
        host = _snmp_operand(ip, port)
        if host is None:
            return None, {
                "type": "unknown",
                "message": "Refused SNMP address: not an IP address or host name",
            }

        # -On: numeric OIDs. -Oe: enumerations as bare integers, not "up(1)".
        # -OU: no MIB UNITS after a number, not "16313768 kB". snmp.conf can
        # override both, so _parse_snmp_line accepts either form.
        args = [
            "-t", str(SNMP_TIMEOUT), "-r", str(SNMP_RETRIES),
            "-On", "-Oe", "-OU",
        ]

        if version == "v2c":
            community = target.get("community", "public")
            args.extend(["-v2c", "-c", community])
        elif version == "v3":
            username = target.get("username")
            if not username:
                return None, {
                    "type": "unknown",
                    "message": "Missing username for SNMPv3",
                }

            sec_level = target.get("security_level", "no_auth_no_priv")
            level_map = {
                "no_auth_no_priv": "noAuthNoPriv",
                "auth_no_priv": "authNoPriv",
                "auth_priv": "authPriv",
            }
            args.extend([
                "-v3",
                "-l", level_map.get(sec_level, "noAuthNoPriv"),
                "-u", username,
            ])

            if sec_level in ("auth_no_priv", "auth_priv"):
                auth_proto = {"md5": "MD5", "sha": "SHA"}
                args.extend([
                    "-a",
                    auth_proto.get(
                        target.get("auth_protocol", "sha"), "SHA"
                    ),
                    "-A", target.get("auth_password", ""),
                ])
            if sec_level == "auth_priv":
                priv_proto = {"des": "DES", "aes": "AES"}
                args.extend([
                    "-x",
                    priv_proto.get(
                        target.get("priv_protocol", "aes"), "AES"
                    ),
                    "-X", target.get("priv_password", ""),
                ])
        else:
            return None, {
                "type": "unknown",
                "message": "Unsupported SNMP version: {}".format(version),
            }

        # "--": everything after it is an operand. glibc's getopt reads
        # options anywhere on the line, so without it a server-pushed host or
        # OID starting with "-" was an snmpget option ("-Lf <file>" appends
        # to a file as the agent's user). Every getopt net-snmp can use
        # (glibc, musl, Cygwin, its own snmplib/getopt.c) stops at "--", and
        # snmp_parse_args then reads the host as argv[optind].
        args.extend(["--", host])
        return args, None

    def _poll_device(self, target):
        """Poll a single SNMP device. Runs in a worker thread."""
        device_id = target["device_id"]

        base_args, error = self._build_base_args(target)
        if error:
            return {"device_id": device_id, "error": error}

        capabilities = target.get("capabilities", ["system", "if_table"])
        result = {"device_id": device_id}

        if "system" in capabilities:
            system, error = self._poll_system(base_args)
            if error:
                log(
                    "SNMP system poll failed for {}: {}".format(
                        device_id, log_safe(error.get("message", ""))
                    ),
                    "error",
                )
                return {"device_id": device_id, "error": error}
            result["system"] = system

        if "if_table" in capabilities:
            ifaces, counters, hc, error = self._poll_interfaces(base_args)
            if error:
                log(
                    "SNMP interface poll failed for {}: {}".format(
                        device_id, log_safe(error.get("message", ""))
                    ),
                    "error",
                )
                return {"device_id": device_id, "error": error}
            result["interfaces"] = ifaces
            result["interface_metrics"] = counters
            result["hc_counters"] = hc

        custom_oids = target.get("custom_oids", [])
        if custom_oids:
            custom, error = self._poll_custom_oids(base_args, custom_oids)
            if error:
                log(
                    "SNMP custom OID poll failed for {}: {}".format(
                        device_id, log_safe(error.get("message", ""))
                    ),
                    "error",
                )
                # Non-fatal: the device's other data still ships, and so do
                # the custom OIDs read when only some values were not numbers.
                result["custom_metrics_error"] = error
            if custom is not None:
                result["custom_metrics"] = custom

        return result

    def _poll_custom_oids(self, base_args, custom_oids):
        """Get custom OIDs via snmpget.

        Args:
            base_args: CLI args for auth/version
            custom_oids: list of {"name": str, "oid": str, "type": str}
                type is "gauge", "counter", or "string"

        Returns:
            tuple: (metrics_list, error_dict_or_None). Both are set when
            some gauge or counter values were not numbers: the others are
            still read, and the error names the ones left out (the server
            drops a value that is not a number without a word, #278).
        """
        # Numeric OIDs only: a symbolic one ("sysName.0") never matches the
        # -On output, and anything else fails the whole snmpget. Behind "--"
        # (_build_base_args) none can be read as an option either way.
        polled, refused = [], []
        for entry in custom_oids:
            oid = entry.get("oid")
            if isinstance(oid, str) and _NUMERIC_OID.fullmatch(oid):
                polled.append(entry)
            else:
                quoted = str(oid)[:_VALUE_IN_ERROR_CHARS]
                refused.append("{}={!r}".format(entry.get("name"), quoted))

        metrics = []
        not_numbers = []
        ambiguous = []
        if polled:
            args = base_args + [entry["oid"] for entry in polled]
            stdout, error = _run_snmp_cmd("snmpget", args, SNMP_TIMEOUT + 5)
            if error:
                return None, error

            # OID -> the entries that ask for it, keyed without the leading
            # dot a template may spell (#279): -On prints every OID with one,
            # and _parse_snmp_line strips it. Two entries may ask for one
            # OID, and snmpget then answers it twice.
            entries_by_oid = {}
            for entry in polled:
                entries_by_oid.setdefault(entry["oid"].lstrip("."), []).append(entry)

            answers = _poll_answers(stdout)
            answered = {}
            for oid, _ in answers:
                answered[oid] = answered.get(oid, 0) + 1
            for oid, val in answers:
                if val is None:
                    continue
                entries = entries_by_oid.pop(oid, ())
                # snmpget answers an OID once per time it was asked. More
                # lines than that: a multi-line string value (net-snmp prints
                # a hinted string's newlines as they are) carried a line that
                # reads as this OID's answer, and nothing tells which is real.
                if entries and answered[oid] > len(entries):
                    ambiguous.extend(str(entry.get("name")) for entry in entries)
                    continue
                for entry in entries:
                    if entry.get("type", "gauge") == "string":
                        value = val
                    else:
                        value = _to_number(val)
                        if value is None:
                            quoted = val[:_VALUE_IN_ERROR_CHARS]
                            not_numbers.append("{}={!r}".format(entry["name"], quoted))
                            continue
                    metrics.append({"name": entry["name"], "oid": oid, "value": value})

        problems = []
        if refused:
            problems.append("not a numeric OID: {}".format(", ".join(refused)))
        if ambiguous:
            problems.append("answered more than once: {}".format(", ".join(ambiguous)))
        if not_numbers:
            problems.append("not a number: {}".format(", ".join(not_numbers)))
        if problems:
            error_type = "config_error" if refused else "parse_error"
            message = scrub_message("; ".join(problems))
            return metrics, {"type": error_type, "message": message}
        return metrics, None

    def _poll_system(self, base_args):
        """Get system info via snmpget.

        Returns:
            tuple: (system_dict, error_dict_or_None)
        """
        args = base_args + [
            OID_SYS_NAME,
            OID_SYS_DESCR,
            OID_SYS_UPTIME,
            OID_SYS_OBJECT_ID,
        ]
        stdout, error = _run_snmp_cmd("snmpget", args, SNMP_TIMEOUT + 5)
        if error:
            return None, error

        system = {}
        object_ids = []
        for oid, val in _poll_answers(stdout):
            if oid == OID_SYS_OBJECT_ID:
                object_ids.append(val)
            if val is None:
                continue
            if oid == OID_SYS_NAME:
                system["sys_name"] = val
            elif oid == OID_SYS_DESCR:
                system["sys_descr"] = val
            elif oid == OID_SYS_OBJECT_ID:
                # As net-snmp prints it, leading dot included; absent when
                # the device answers No Such (skipped above).
                system["sys_object_id"] = val
            elif oid == OID_SYS_UPTIME:
                try:
                    system["sys_uptime"] = int(val) * 10
                except (ValueError, TypeError):
                    system["sys_uptime"] = 0
        if len(object_ids) > 1:
            # Printed twice (a No Such included): a multi-line sysName or
            # sysDescr can carry a line that reads as it, and it picks the
            # device's templates. Absent, never the forged one.
            system.pop("sys_object_id", None)

        return system, None

    def _poll_interfaces(self, base_args):
        """Walk ifTable and ifXTable via snmpbulkwalk.

        Returns:
            tuple: (interfaces_list, counters_list, hc_bool,
                    error_dict_or_None)
        """
        interfaces = {}
        counters = {}
        hc_counters = False

        # Walk ifTable (required)
        args = base_args + [IF_TABLE_PREFIX]
        stdout, error = _run_snmp_cmd(
            "snmpbulkwalk", args, SNMP_TIMEOUT * 3 + 5
        )
        if error:
            return None, None, False, error

        self._parse_table(
            stdout, IF_TABLE_PREFIX, IFTABLE_COLUMNS,
            interfaces, counters, None
        )

        # Walk ifXTable (optional -- may not be supported)
        hc_data = {}
        hc_supported = True
        args = base_args + [IF_XTABLE_PREFIX]
        stdout, error = _run_snmp_cmd(
            "snmpbulkwalk", args, SNMP_TIMEOUT * 3 + 5
        )
        if not error and stdout:
            hc_supported = self._parse_table(
                stdout, IF_XTABLE_PREFIX, IFXTABLE_COLUMNS,
                interfaces, counters, hc_data
            )

        # Apply HC counters (override 32-bit bytes_in/bytes_out)
        if hc_supported and hc_data:
            hc_counters = True
            for idx, fields in hc_data.items():
                if idx in counters:
                    counters[idx].update(fields)

        # Fill defaults for missing ifXTable fields
        for iface in interfaces.values():
            iface.setdefault("if_name", "")
            iface.setdefault("if_alias", "")
            iface.setdefault("if_speed", 0)

        # Ensure counters exist for all discovered interfaces
        for if_index in interfaces:
            counters.setdefault(if_index, {"if_index": if_index})

        for idx in counters:
            for field in (
                "bytes_in", "bytes_out", "packets_in", "packets_out",
                "errors_in", "errors_out", "discards_in", "discards_out",
                "broadcast_in", "broadcast_out",
            ):
                counters[idx].setdefault(field, 0)

        return (
            list(interfaces.values()),
            list(counters.values()),
            hc_counters,
            None,
        )

    def _parse_table(
        self, stdout, prefix, columns, interfaces, counters, hc_data
    ):
        """Parse snmpbulkwalk output for a table.

        Populates interfaces/counters/hc_data dicts in place.

        Returns:
            bool: True if HC counters are supported (no noSuch seen).
        """
        hc_supported = True
        names = _port_names(stdout)
        for oid, val in _poll_answers(stdout):
            if val is None:
                hc_supported = False
                continue
            if not oid.startswith(prefix + "."):
                continue
            suffix = oid[len(prefix) + 1 :]
            parts = suffix.split(".", 1)
            if len(parts) != 2:
                continue
            column, if_index_str = parts
            try:
                if_index = int(if_index_str)
            except (ValueError, TypeError):
                continue
            if column not in columns:
                continue
            bucket, field_name, converter = columns[column]
            if field_name == "if_name":
                val = names[oid]
            try:
                value = converter(val)
            except (ValueError, TypeError):
                continue
            if bucket == "meta":
                interfaces.setdefault(if_index, {"if_index": if_index})
                interfaces[if_index][field_name] = value
            elif bucket == "hc" and hc_data is not None and hc_supported:
                hc_data.setdefault(if_index, {})
                hc_data[if_index][field_name] = value
            elif bucket == "counter":
                counters.setdefault(if_index, {"if_index": if_index})
                counters[if_index][field_name] = value
        return hc_supported
