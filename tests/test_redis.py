"""Tests for the Redis/Valkey INFO collector (server issue #491).

Only socket.create_connection is mocked; each scenario feeds a canned INFO
reply back through the real read loop + parser, so the whole
config-in -> parse -> payload-out pipeline is exercised.
"""

import json
import os
from unittest.mock import MagicMock, patch

import pytest

from fivenines_agent import redis


def _fake_socket(reply_bytes):
    """A socket whose recv() returns the whole reply once, then b'' to end the
    read loop (mirrors Redis closing the connection after QUIT)."""
    sock = MagicMock()
    sock.recv.side_effect = [reply_bytes, b""]
    return sock


def _info_reply(text, prefix=b""):
    """A real Redis reply: the AUTH reply (if any), the INFO bulk string, then
    QUIT's +OK."""
    return prefix + b"$%d\r\n" % len(text) + text + b"\r\n+OK\r\n"


# --- _parse_nested --------------------------------------------------------


def test_parse_nested_mixed_numeric_and_string():
    out = redis._parse_nested("ip=10.0.0.2,port=6379,state=online,offset=42,lag=0")
    assert out == {
        "ip": "10.0.0.2",
        "port": 6379.0,
        "state": "online",
        "offset": 42.0,
        "lag": 0.0,
    }


def test_parse_nested_skips_segment_without_equals():
    # A malformed comma segment ('garbage') is dropped, not fatal; the float
    # path (port) and the string fallback (ip/state) both still apply.
    out = redis._parse_nested("ip=10.0.0.2,garbage,port=6379,state=online")
    assert out == {"ip": "10.0.0.2", "port": 6379.0, "state": "online"}


# --- redis_metrics: connection / auth / read loop -------------------------


def test_no_password_omits_auth():
    sent = []
    sock = _fake_socket(_info_reply(b"# Server\r\nrole:master\r\n"))
    sock.sendall.side_effect = sent.append
    with patch("fivenines_agent.redis.socket.create_connection", return_value=sock):
        out = redis.redis_metrics(port=6379)
    assert out == {"role": "master"}
    assert b"AUTH" not in b"".join(sent)


def test_password_sends_auth_before_info():
    sent = []
    sock = _fake_socket(_info_reply(b"# Server\r\nrole:master\r\n", prefix=b"+OK\r\n"))
    sock.sendall.side_effect = sent.append
    with patch("fivenines_agent.redis.socket.create_connection", return_value=sock):
        out = redis.redis_metrics(port=6379, password="s3cr3t")
    assert out == {"role": "master"}
    wire = b"".join(sent)
    # RESP array framing: AUTH carries the password as a length-prefixed bulk
    # string (pure data -- CRLF inside a password can never become a protocol
    # line break), and AUTH is issued before INFO/QUIT.
    auth_frame = b"*2\r\n$4\r\nAUTH\r\n$6\r\ns3cr3t\r\n"
    assert auth_frame in wire
    assert (
        wire.index(auth_frame) < wire.index(b"$4\r\nINFO") < wire.index(b"$4\r\nQUIT")
    )


def test_socket_error_returns_none():
    # A connection/socket error returns None via the except path (server sees
    # no 'redis' key and skips the block), distinct from a reachable-but-empty
    # reply which returns {}.
    with patch(
        "fivenines_agent.redis.socket.create_connection",
        side_effect=OSError("connection refused"),
    ):
        assert redis.redis_metrics(port=6379) is None


def test_empty_reply_returns_empty_dict():
    sock = MagicMock()
    sock.recv.side_effect = [b""]  # closed immediately, no data
    with patch("fivenines_agent.redis.socket.create_connection", return_value=sock):
        assert redis.redis_metrics(port=6379) == {}


def test_auth_failure_reply_returns_empty_dict():
    reply = b"-WRONGPASS invalid username-password pair or user is disabled.\r\n"
    sock = _fake_socket(reply)
    with patch("fivenines_agent.redis.socket.create_connection", return_value=sock):
        assert redis.redis_metrics(port=6379, password="wrong") == {}


# --- parser resilience & traps --------------------------------------------


def test_malformed_numeric_line_is_skipped_not_fatal():
    # One bad line must not sink the whole payload (per-line resilience).
    reply = b"# Memory\r\nused_memory:notanumber\r\nconnected_clients:7\r\n"
    sock = _fake_socket(_info_reply(reply))
    with patch("fivenines_agent.redis.socket.create_connection", return_value=sock):
        out = redis.redis_metrics(port=6379)
    assert "used_memory" not in out
    assert out["connected_clients"] == 7.0


def test_ipv6_multicolon_slave_line_does_not_crash():
    # The old split(':') 2-tuple unpack would crash here; partition(':', 1)
    # keeps the slaveN value (including IPv6 ip=::) intact.
    reply = (
        b"# Replication\r\nrole:master\r\n"
        b"slave0:ip=fe80::1,port=6379,state=online,offset=1,lag=0\r\n"
    )
    sock = _fake_socket(_info_reply(reply))
    with patch("fivenines_agent.redis.socket.create_connection", return_value=sock):
        out = redis.redis_metrics(port=6379)
    assert out["role"] == "master"
    assert out["slave0"] == {
        "ip": "fe80::1",
        "port": 6379.0,
        "state": "online",
        "offset": 1.0,
        "lag": 0.0,
    }


def test_substring_keys_are_not_captured():
    # Exact-key matching: used_memory must not swallow used_memory_rss/peak,
    # and maxmemory must not swallow maxmemory_policy.
    reply = (
        b"# Memory\r\n"
        b"used_memory:100\r\nused_memory_rss:200\r\nused_memory_peak:300\r\n"
        b"maxmemory:0\r\nmaxmemory_policy:noeviction\r\n"
    )
    sock = _fake_socket(_info_reply(reply))
    with patch("fivenines_agent.redis.socket.create_connection", return_value=sock):
        out = redis.redis_metrics(port=6379)
    assert out == {"used_memory": 100.0, "maxmemory": 0.0}


# --- cross-repo contract (fivenines-server) -------------------------------

_FIXTURE_PATH = os.path.join(
    os.path.dirname(__file__), "fixtures", "redis_contract_payload.json"
)

# Existing keys the pre-#491 server already read (or that shipped in the
# payload) -- must stay byte-compatible in name and shape.
_LEGACY_KEYS = {
    "redis_version",
    "connected_clients",
    "maxclients",
    "blocked_clients",
    "evicted_keys",
    "expired_keys",
    "uptime_in_seconds",
    "evicted_clients",
    "total_connections_received",
    "total_commands_processed",
}

# Fields #491 adds. A parser regression that drops one must fail loudly here.
_NEW_KEYS = {
    "used_memory",
    "maxmemory",
    "mem_fragmentation_ratio",
    "instantaneous_ops_per_sec",
    "keyspace_hits",
    "keyspace_misses",
    "role",
    "connected_slaves",
    "master_repl_offset",
    "rdb_last_save_time",
    "rdb_last_bgsave_status",
    "aof_enabled",
}


def test_contract_fixture_round_trip():
    """SHARED FIXTURE (cross-repo contract): fixtures/redis_contract_payload.json.

    Asserted on both sides:
    - here: redis_metrics(**fixture["config"]) must equal each scenario's
      "payload" with only socket.create_connection mocked (the scenario's raw
      "info" is fed back as the reply), pinning parse -> payload;
    - fivenines-server: spec/requests/api_collect_redis_spec.rb posts each
      "payload" under data["redis"] and asserts Ingesters::Agent ingests it.

    Change the payload shape only in lockstep with the server spec and its
    byte-identical fixture copy.
    """
    with open(_FIXTURE_PATH) as f:
        fixture = json.load(f)
    config = fixture["config"]

    for name, scenario in fixture["scenarios"].items():
        sock = _fake_socket(scenario["info"].encode())
        with patch("fivenines_agent.redis.socket.create_connection", return_value=sock):
            out = redis.redis_metrics(**config)
        assert out == scenario["payload"], "scenario '{}' drifted".format(name)

    scenarios = fixture["scenarios"]

    # master carries every section: legacy keys stay, new keys arrive, nested
    # db*/slave* shapes hold, and substring traps never leak in.
    master = scenarios["master"]["payload"]
    assert _LEGACY_KEYS <= set(master)
    assert _NEW_KEYS <= set(master)
    assert master["slave0"]["state"] == "online"
    assert master["slave0"]["port"] == 6379.0
    assert set(master["db0"]) == {"keys", "expires", "avg_ttl"}
    for trap in ("used_memory_rss", "used_memory_peak", "maxmemory_policy"):
        assert trap not in master

    # replica exposes the replica-only link fields; a standalone/master must not.
    replica = scenarios["replica"]["payload"]
    assert replica["role"] == "slave"
    assert {
        "master_link_status",
        "slave_repl_offset",
        "master_last_io_seconds_ago",
    } <= (set(replica))
    assert "master_link_status" not in scenarios["standalone"]["payload"]

    # Valkey ships its own version string alongside the compat redis_version.
    valkey = scenarios["valkey"]["payload"]
    assert valkey["valkey_version"] == "8.0.1"
    assert valkey["redis_version"] == "7.2.4"

    # A denied reply degrades to {} (server presence gate skips it).
    assert scenarios["auth_failure"]["payload"] == {}


def test_fixture_config_is_the_documented_shape():
    """The agent receives config["redis"] == {port, password?}; the fixture's
    'config' pins that contract shape (no host, no new keys)."""
    with open(_FIXTURE_PATH) as f:
        fixture = json.load(f)
    assert set(fixture["config"]) <= {"port", "password"}
    assert fixture["agent_min_version"] == "1.11.0"


def test_crlf_in_password_cannot_inject_commands():
    """REGRESSION (security): the old inline framing joined commands with CRLF,
    so a hostile config-supplied password ("x\\r\\nCONFIG SET ...") injected
    arbitrary commands into the local Redis. Under RESP array framing the
    password travels as one length-prefixed bulk string: the CRLFs are data."""
    sent = []
    sock = _fake_socket(b"+OK\r\n")
    sock.sendall.side_effect = sent.append
    hostile = "x\r\nCONFIG SET dir /tmp\r\nSET pwn 1"
    with patch("fivenines_agent.redis.socket.create_connection", return_value=sock):
        redis.redis_metrics(port=6379, password=hostile)
    wire = b"".join(sent)
    # The whole hostile string is inside ONE bulk string whose declared length
    # covers it entirely -- so the embedded CONFIG SET is content, not a command.
    payload = hostile.encode()
    assert b"$" + str(len(payload)).encode() + b"\r\n" + payload + b"\r\n" in wire
    # And no bulk command frame for CONFIG exists (an injected command would
    # appear as its own frame or inline line).
    assert not wire.startswith(b"CONFIG") and b"\r\nCONFIG SET dir /tmp\r\nSET" in wire


def test_resp_command_frames_arguments():
    assert redis._resp_command("INFO") == b"*1\r\n$4\r\nINFO\r\n"
    assert redis._resp_command("AUTH", "p w") == b"*2\r\n$4\r\nAUTH\r\n$3\r\np w\r\n"


def test_resp_command_uses_byte_length_for_multibyte_arguments():
    """The bulk length MUST be the UTF-8 BYTE length, not the character count:
    a shorter declared length would leak the password's trailing bytes
    (attacker-controllable, CRLFs included) outside the bulk string --
    re-opening the injection this framing exists to close."""
    # "p\u00e9w" is 3 characters but 4 UTF-8 bytes (escape form keeps the
    # repo ASCII-only).
    frame = redis._resp_command("AUTH", "p\u00e9w")
    assert frame == b"*2\r\n$4\r\nAUTH\r\n$4\r\np\xc3\xa9w\r\n"


# --- read bounds (server-pushed port: the listener may not be Redis) -------


def test_trickling_reply_cut_at_the_read_deadline_is_discarded():
    """A listener that keeps trickling bytes never trips the per-recv socket
    timeout, so the read stops at the wall-clock deadline -- it never waits
    for the rest -- and reports None: the cut landed mid-line, and a prefix
    would ship connected_clients 12 for 1234 (#240)."""
    clock = MagicMock()
    clock.monotonic.side_effect = [100.0, 100.0, 100.0 + redis._READ_DEADLINE_S + 1]
    sock = MagicMock()
    sock.recv.side_effect = [b"# Clients\r\nconnected_clients:12", b"34\r\n"]
    with patch(
        "fivenines_agent.redis.socket.create_connection", return_value=sock
    ), patch("fivenines_agent.redis.time", clock), patch(
        "fivenines_agent.redis.log"
    ) as mock_log:
        out = redis.redis_metrics(port=6379)

    assert out is None
    assert sock.recv.call_count == 1
    sock.close.assert_called_once()
    mock_log.assert_called_once_with(
        "Redis INFO read exceeded deadline; discarded", "error"
    )


def test_oversized_reply_cut_at_the_size_cap_is_discarded(monkeypatch):
    """A listener that streams without end is cut once the reply passes the
    byte cap, and the read reports None rather than the prefix (#240)."""
    monkeypatch.setattr(redis, "_MAX_REPLY_BYTES", 32)
    first = b"# Server\r\nrole:master\r\nconnected_clients:7\r\n"
    assert len(first) > 32
    sock = MagicMock()
    sock.recv.side_effect = [first, b"maxclients:10000\r\n", b""]
    with patch(
        "fivenines_agent.redis.socket.create_connection", return_value=sock
    ), patch("fivenines_agent.redis.log") as mock_log:
        out = redis.redis_metrics(port=6379)

    assert out is None
    assert sock.recv.call_count == 1
    sock.close.assert_called_once()
    mock_log.assert_called_once_with(
        "Redis INFO reply exceeded size cap; discarded", "error"
    )


def test_socket_closed_while_reading_is_still_closed():
    """A recv that fails mid-read still closes the socket (and the read
    reports None through the except path)."""
    sock = MagicMock()
    sock.recv.side_effect = [b"# Server\r\n", ConnectionResetError("reset")]
    with patch(
        "fivenines_agent.redis.socket.create_connection", return_value=sock
    ), patch("fivenines_agent.redis.log"):
        assert redis.redis_metrics(port=6379) is None
    sock.close.assert_called_once()


def test_bulk_reply_is_parsed_whole_after_the_auth_reply():
    text = b"# Server\r\nrole:master\r\n# Clients\r\nconnected_clients:1234\r\n"
    sock = _fake_socket(_info_reply(text, prefix=b"+OK\r\n"))
    with patch("fivenines_agent.redis.socket.create_connection", return_value=sock):
        out = redis.redis_metrics(port=6379, password="s3cr3t")
    assert out == {"role": "master", "connected_clients": 1234.0}


def test_bulk_reply_shorter_than_announced_is_discarded():
    """Redis closed the connection before the INFO text it announced had
    arrived: every key after the cut would read as missing, so the read
    reports None."""
    text = b"# Server\r\nrole:master\r\n# Clients\r\nconnected_clients:1234\r\n"
    whole = _info_reply(text)
    cut = whole[: whole.index(b"34\r\n")]
    sock = _fake_socket(cut)
    with patch(
        "fivenines_agent.redis.socket.create_connection", return_value=sock
    ), patch("fivenines_agent.redis.log") as mock_log:
        assert redis.redis_metrics(port=6379) is None
    mock_log.assert_called_once_with(
        "Redis INFO reply was cut or malformed; discarded", "error"
    )


def test_bulk_reply_whose_length_does_not_match_is_discarded():
    """An announced length that ends inside the text (no CRLF where it says
    the string ends) would cut "connected_clients:1234" to 12: the reply is
    malformed and the read reports None."""
    text = b"connected_clients:1234\r\n"
    reply = b"$20\r\n" + text + b"\r\n+OK\r\n"
    sock = _fake_socket(reply)
    with patch(
        "fivenines_agent.redis.socket.create_connection", return_value=sock
    ), patch("fivenines_agent.redis.log") as mock_log:
        assert redis.redis_metrics(port=6379) is None
    mock_log.assert_called_once_with(
        "Redis INFO reply was cut or malformed; discarded", "error"
    )


def test_bulk_reply_cut_before_its_closing_crlf_is_discarded():
    text = b"connected_clients:1234\r\n"
    sock = _fake_socket(b"$%d\r\n" % len(text) + text)
    with patch(
        "fivenines_agent.redis.socket.create_connection", return_value=sock
    ), patch("fivenines_agent.redis.log"):
        assert redis.redis_metrics(port=6379) is None


def _read(reply, password=None):
    sock = _fake_socket(reply)
    with patch(
        "fivenines_agent.redis.socket.create_connection", return_value=sock
    ), patch("fivenines_agent.redis.log") as mock_log:
        out = redis.redis_metrics(port=6379, password=password)
    return out, mock_log


@pytest.mark.parametrize(
    "reply",
    [
        # A listener that is not Redis, whole or cut mid-line: neither
        # "connected_clients:12" for 1234 nor the lines before it.
        b"role:master\r\nconnected_clients:12\r\n",
        b"role:master\r\nconnected_clients:12",
        # An announced length shorter than the text: the rest is no reply.
        b"$11\r\nrole:master\r\nconnected_clients:1234\r\n\r\n+OK\r\n",
        # A bulk header that is not "$<digits>\r\n", or longer than a reply
        # the cap allows.
        b"$100\nrole:master\r\n",
        b"$10000000000\r\nrole:master\r\n",
        b"$-1\r\n+OK\r\n",
        # A simple-string reply cut before its CRLF, or holding a bare LF.
        b"$13\r\nrole:master\r\n\r\n+O",
        b"$13\r\nrole:master\r\n\r\n+OK\nconnected_clients:7\r\n",
        # More replies than the two commands sent (INFO, QUIT) asked for.
        b"$13\r\nrole:master\r\n\r\n$21\r\nconnected_clients:7\r\n\r\n+OK\r\n",
    ],
    ids=[
        "unframed",
        "unframed-cut",
        "short-length",
        "bare-lf-header",
        "huge-length",
        "nil",
        "cut-quit-reply",
        "bare-lf-line",
        "extra-reply",
    ],
)
def test_reply_that_is_not_whole_resp_is_discarded(reply):
    out, mock_log = _read(reply)
    assert out is None
    mock_log.assert_called_once_with(
        "Redis INFO reply was cut or malformed; discarded", "error"
    )


def test_info_answered_with_an_error_reads_as_no_info():
    out, mock_log = _read(b"-NOAUTH Authentication required.\r\n+OK\r\n")
    assert out == {}
    mock_log.assert_not_called()


def test_auth_answered_but_info_not_reads_as_no_info():
    out, _ = _read(b"+OK\r\n", password="s3cr3t")
    assert out == {}


def test_each_recv_waits_only_what_is_left_of_the_deadline():
    """A recv started just before the deadline cannot outlast it by a whole
    socket timeout: its timeout is what is left, and a recv that times out
    reports the deadline."""
    clock = MagicMock()
    clock.monotonic.side_effect = [100.0, 100.0, 104.5]
    sock = MagicMock()
    sock.recv.side_effect = [b"# Clients\r\n", TimeoutError("timed out")]
    with patch(
        "fivenines_agent.redis.socket.create_connection", return_value=sock
    ), patch("fivenines_agent.redis.time", clock), patch(
        "fivenines_agent.redis.log"
    ) as mock_log:
        assert redis.redis_metrics(port=6379) is None

    timeouts = [c.args[0] for c in sock.settimeout.call_args_list]
    assert timeouts == [redis._READ_DEADLINE_S, redis._READ_DEADLINE_S - 4.5]
    sock.close.assert_called_once()
    mock_log.assert_called_once_with(
        "Redis INFO read exceeded deadline; discarded", "error"
    )


@pytest.mark.parametrize("password", [None, "s3cr3t"], ids=["no password", "password"])
def test_a_connection_left_open_after_quit_is_read_without_waiting(password):
    """Once every command sent is answered the read is over: a server that
    does not close after QUIT (#448) costs no wait and loses no figure. A
    reply that comes in pieces is still read to its last byte."""
    prefix = b"+OK\r\n" if password else b""
    reply = _info_reply(b"# Clients\r\nconnected_clients:7\r\n", prefix=prefix)
    sock = MagicMock()
    # The recv after the last piece would wait for the deadline.
    sock.recv.side_effect = [reply[:-3], reply[-3:], TimeoutError("timed out")]
    with patch("fivenines_agent.redis.socket.create_connection", return_value=sock):
        out = redis.redis_metrics(port=6379, password=password)
    assert out == {"connected_clients": 7.0}
    assert sock.recv.call_count == 2
    sock.close.assert_called_once()


def test_a_text_in_place_of_the_answer_to_quit_is_no_end():
    """One reply more than the commands sent is no Redis, also when the last
    one comes by itself."""
    info = b"$13\r\nrole:master\r\n\r\n"
    clients = b"$21\r\nconnected_clients:7\r\n\r\n"
    sock = MagicMock()
    sock.recv.side_effect = [info + clients, b"+OK\r\n", b""]
    with patch("fivenines_agent.redis.socket.create_connection", return_value=sock):
        assert redis.redis_metrics(port=6379) is None
