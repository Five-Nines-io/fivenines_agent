import re
import socket
import time

from fivenines_agent.debug import debug, log

# Bounds for the INFO reply read. A real INFO payload is tens of KB; the port
# is server-pushed config, so a local listener that streams forever (RSS) or
# trickles bytes (the 5s socket timeout is per-recv inactivity, so a trickle
# never trips it and would stall the watchdog-bounded loop) must be cut off.
# Same posture as http_body.read_capped_body for the HTTP collectors: a read
# either bound cuts is a failed read, never a prefix (#240).
_MAX_REPLY_BYTES = 1024 * 1024
_READ_DEADLINE_S = 5

# A RESP2 bulk string header: "$<length>\r\n". A length with more digits
# than a 1 MB reply can hold, or a negative (nil) one, is no INFO reply.
_BULK_HEADER = re.compile(rb"\$(\d{1,7})\r\n")


def _resp_command(*args):
    """One command in RESP array framing (length-prefixed bulk strings).

    Every argument is pure DATA under this framing: a CRLF inside a
    config-supplied password is content, never a protocol line break. The
    inline framing this replaces joined commands with \r\n, so a hostile
    password pushed in config ("x\r\nCONFIG SET ...") injected arbitrary
    commands into the local Redis -- and, less dramatically, any password
    containing a space simply broke AUTH (inline args split on whitespace).
    """
    parts = [f"*{len(args)}\r\n".encode()]
    for arg in args:
        data = str(arg).encode()
        parts.append(b"$" + str(len(data)).encode() + b"\r\n" + data + b"\r\n")
    return b"".join(parts)


# Exact INFO keys shipped as strings. Anything the server encodes into a gauge
# (role master=1, master_link_status up=1, rdb_last_bgsave_status ok=1) stays a
# raw string here -- that mapping is the server's job, not the agent's.
STRING_KEYS = frozenset(
    {
        "redis_version",
        "valkey_version",
        "role",
        "master_link_status",
        "rdb_last_bgsave_status",
    }
)

# Exact INFO keys shipped as floats (existing convention: numeric values go
# through float()). Cumulative counters (keyspace_hits/misses, *_repl_offset,
# total_*) ship raw -- the server derives rates/ratios/ages, not the agent.
NUMERIC_KEYS = frozenset(
    {
        # Currently-shipped fields -- kept byte-compatible.
        "uptime_in_seconds",
        "blocked_clients",
        "connected_clients",
        "evicted_clients",
        "maxclients",
        "total_connections_received",
        "total_commands_processed",
        "evicted_keys",
        "expired_keys",
        # Memory (#491).
        "used_memory",
        "maxmemory",
        "mem_fragmentation_ratio",
        # Stats / perf (#491).
        "instantaneous_ops_per_sec",
        "keyspace_hits",
        "keyspace_misses",
        # Replication (#491).
        "connected_slaves",
        "master_repl_offset",
        "slave_repl_offset",
        "master_last_io_seconds_ago",
        # Persistence (#491).
        "rdb_last_save_time",
        "aof_enabled",
    }
)

# Nested "k=v,k=v" INFO lines: db<N> keyspace stats (all-numeric) and slave<N>
# per-replica lines (mixed -- ip/state are strings). Both parse through the
# same per-value try-float()-fallback-to-string helper.
NESTED_KEY_REGEX = re.compile(r"^(?:db\d+|slave\d+)$")


def _as_float(value):
    """float(value), or None if it is not numeric.

    Returning None (rather than raising) keeps a single malformed line from
    sinking the whole tick's payload: the caller simply drops that one key,
    and a missing key stays missing (the server treats absent as not zero).
    """
    try:
        return float(value)
    except ValueError:
        return None


def _parse_nested(value):
    """Parse a comma-separated k=v INFO value into a dict.

    Numeric sub-values become floats (db<N> keyspace counters, slaveN
    port/offset/lag); non-numeric ones (slaveN ip/state) stay strings. A
    segment without '=' is skipped rather than fatal.
    """
    result = {}
    for pair in value.split(","):
        if "=" not in pair:
            continue
        k, _, v = pair.partition("=")
        num = _as_float(v.strip())
        result[k.strip()] = num if num is not None else v.strip()
    return result


def _replies(data):
    """The RESP2 replies in *data*, or None when it is not whole RESP.

    Each reply is ("+" or "-", line) for a simple string or an error, or
    ("$", text) for a bulk string read by its announced length and followed
    by its CRLF. Anything else -- a reply cut before its end, a line holding
    a bare LF, a bulk string whose CRLF is not where its length says (a
    wrong length would cut a value short), bytes that start no reply (a
    listener that is not Redis) -- makes the whole reply unreadable: a part of it would ship every key
    after the cut as missing.
    """
    replies = []
    pos = 0
    while pos < len(data):
        kind = chr(data[pos])
        if kind in ("+", "-"):
            line = pos + 1
            end = data.find(b"\r\n", line)
            if end < 0 or b"\n" in data[line:end]:
                return None
            replies.append((kind, data[line:end]))
            pos = end + 2
        elif kind == "$":
            match = _BULK_HEADER.match(data, pos)
            if match is None:
                return None
            start = match.end()
            end = start + int(match.group(1))
            if not data.startswith(b"\r\n", end):
                return None
            replies.append(("$", data[start:end]))
            pos = end + 2
        else:
            return None
    return replies


def _info_text(data, info_index, sent):
    """The INFO text of a reply read to its end, b"" when Redis answered
    INFO with no text (an error such as -NOAUTH, or no answer at all), or
    None when the reply is not whole RESP (see _replies) or holds more
    replies than the *sent* commands asked for.

    *info_index* is INFO's place among the commands sent (1 after AUTH).
    """
    replies = _replies(data)
    if replies is None or len(replies) > sent:
        return None
    if len(replies) <= info_index:
        return b""
    kind, text = replies[info_index]
    return text if kind == "$" else b""


def _parse_info(text):
    """Parse a raw INFO reply into the outgoing metrics dict.

    Cherry-picks exact keys (STRING_KEYS / NUMERIC_KEYS / nested db*/slave*)
    out of the full response. Blank lines, section headers ('# ...'), the RESP
    bulk-length line ('$<n>'), and simple-string / error replies ('+OK',
    '-WRONGPASS ...') carry no ':' key we know, so they are skipped. A single
    unparseable line drops only its own key, never the whole payload.
    """
    metrics = {}
    for line in text.split("\n"):
        line = line.strip()
        if not line or line.startswith("#") or ":" not in line:
            continue
        # split(':', 1) via partition: slaveN values carry extra ':' (and IPv6
        # ip=::1), so a naive 2-tuple unpack would crash the moment a slaveN
        # line becomes collectable.
        key, _, value = line.partition(":")
        key = key.strip()
        value = value.strip()
        if key in STRING_KEYS:
            metrics[key] = value
        elif key in NUMERIC_KEYS:
            num = _as_float(value)
            if num is not None:
                metrics[key] = num
        elif NESTED_KEY_REGEX.match(key):
            metrics[key] = _parse_nested(value)
    return metrics


@debug("redis_metrics")
def redis_metrics(port=6379, password=None):
    try:
        # create_connection handles IPv4/IPv6 address selection.
        s = socket.create_connection(("localhost", int(port)), timeout=5)

        commands = []
        if password:
            commands.append(_resp_command("AUTH", password))
        info_index = len(commands)
        commands.append(_resp_command("INFO"))
        commands.append(_resp_command("QUIT"))

        # RESP array framing, never the inline protocol: see _resp_command.
        s.sendall(b"".join(commands))

        # A read either bound cuts is a failed read (None), never the prefix
        # that arrived: a cut can land mid-line ("connected_clients:12" of
        # 1234) and drops every key after it, and the server writes
        # connected_clients 0 for a block that lacks it (#240).
        data = bytearray()
        deadline = time.monotonic() + _READ_DEADLINE_S
        try:
            while True:
                # Each recv waits at most what is left of the deadline, so a
                # read started just before it cannot outlast it by a whole
                # socket timeout.
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    log("Redis INFO read exceeded deadline; discarded", "error")
                    return None
                s.settimeout(remaining)
                try:
                    chunk = s.recv(4096)
                except socket.timeout:
                    log("Redis INFO read exceeded deadline; discarded", "error")
                    return None
                if not chunk:
                    break
                data += chunk
                if len(data) > _MAX_REPLY_BYTES:
                    log("Redis INFO reply exceeded size cap; discarded", "error")
                    return None
                # Every command is answered: done. Some servers keep the
                # connection open after QUIT, and waiting for its end spent
                # the whole deadline, then discarded the reading (#448).
                replies = _replies(data) or ()
                if len(replies) >= len(commands) and replies[-1][0] != "$":
                    break  # QUIT's answer is a line, never a text
        finally:
            s.close()

        text = _info_text(bytes(data), info_index, len(commands))
        if text is None:
            log("Redis INFO reply was cut or malformed; discarded", "error")
            return None

        # A denied reply (-WRONGPASS, -NOAUTH) or an empty response carries no
        # INFO text and yields {}; the server's presence gate skips an empty
        # block. A socket/connection error raises and returns None via the
        # except path below.
        return _parse_info(text.decode("utf-8", errors="ignore"))

    except Exception as e:
        log(f"Error collecting Redis metrics: {e}", "error")
