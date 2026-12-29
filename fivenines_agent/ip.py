import contextlib
import http.client
import ipaddress
import socket
import ssl
import sys
import time
import traceback

import certifi
import psutil

from fivenines_agent.debug import debug, log
from fivenines_agent.dns_resolver import DNSResolver, forget_after_connect_failure

# Cache timestamps use CLOCK_BOOTTIME on Linux (counts suspended time) so
# NTP rollback, suspend, and VM restore all advance the clock as expected.
# Falls back to time.monotonic() on platforms without CLOCK_BOOTTIME, which
# is correct for NTP rollback and VM restore but not for suspend.
_ip_v4_cache = {"timestamp": 0, "ip": None, "failures": 0}
_ip_v6_cache = {"timestamp": 0, "ip": None, "failures": 0}


def _now():
    """Monotonic seconds; counts suspend on Linux via CLOCK_BOOTTIME."""
    try:
        return time.clock_gettime(time.CLOCK_BOOTTIME)
    except (AttributeError, OSError):
        return time.monotonic()


# Positive cache TTL. A host's public IP changes ~never, and 60 (the previous
# value) never actually hit at the default 60s collection interval -- ticks are
# spaced >= interval apart, so every tick refetched: DNS + TCP + TLS to
# ip.fivenines.io, twice with both families enabled, fleet-wide. 15 minutes
# bounds change-detection latency (DHCP renew, failover) at 1/15th the cost.
POSITIVE_CACHE_TTL = 900

# Negative cache backoff schedule (seconds), indexed by consecutive failure
# count. The first failure deliberately does NOT cache so a single transient
# error (one bad packet, a TLS hiccup, ip.fivenines.io 503) recovers on the
# very next tick without burning a 5 minute window of null payloads. From the
# second consecutive failure onward we back off so a permanently-broken host
# (no IPv6, no driver) stops spamming the journal. See issue #42.
NEGATIVE_BACKOFF_SCHEDULE = (60, 120, 240, 300)

# Maximum length of a response body we will attempt to parse as an IP.
# IPv6 addresses fit in ~45 chars; anything longer is HTML or junk.
MAX_RESPONSE_BODY = 64

# Process-wide TLS context, built lazily: create_default_context re-parses the
# whole CA bundle (~200KB of PEM) on every call, which was paid per fetch.
_ssl_context = None


def _get_ssl_context():
    global _ssl_context
    if _ssl_context is None:
        ctx = ssl.create_default_context(cafile=certifi.where())
        # Python 3.10+ already defaults to TLS 1.2; pinned here so the floor
        # does not depend on the interpreter and OpenSSL a build bundles.
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        _ssl_context = ctx
    return _ssl_context


def _negative_backoff(failures):
    """How long to suppress retries given the consecutive failure count."""
    if failures <= 1:
        return 0
    idx = min(failures - 2, len(NEGATIVE_BACKOFF_SCHEDULE) - 1)
    return NEGATIVE_BACKOFF_SCHEDULE[idx]


def _first_failure(cache):
    """True while this is the first failure of a streak (any success resets).

    One owner for the rule: the log level, the connection's per-address level
    and the traceback guard all read it here rather than re-deriving it.
    """
    return cache.get("failures", 0) == 0


def _log_failure(cache, message, category="fetch"):
    """Log a fetch failure: loud once per kind, debug for the repeats.

    A family that cannot work here -- no IPv6 on the box, egress blocked --
    fails every backoff window for as long as that stays true, and at error
    level that is a journal line every few minutes about a condition the
    operator was told about the first time.

    The latch is keyed on the KIND of failure, not just a counter, because
    the kinds are not interchangeable: "ip.fivenines.io returned a non-IPv4
    body" (a captive portal, a hijacked endpoint) is the most security-
    relevant line this module emits, and a counter already raised by ordinary
    connect errors would bury it at debug forever. `failures` resets on any
    success, so the first failure of a NEW outage is loud again too.
    """
    loud = _first_failure(cache) or cache.get("last_failure") != category
    cache["last_failure"] = category
    log(message, "error" if loud else "debug")


def _ipv6_configured():
    """True when the host has an IPv6 address it could source traffic from.

    A v4-only host (a container on a v4-only bridge is the common case) would
    otherwise pay a DNS lookup plus a connect that can only fail, every
    backoff window, forever. Checking the interface list first turns that into
    no network work at all.

    Deliberately conservative: a ULA counts as configured (NPTv6 exists), and
    any error reading the interface list falls through to attempting the
    fetch, because "cannot tell" must never be reported as "no IPv6".
    """
    try:
        addrs = psutil.net_if_addrs()
    except Exception:
        return True

    # Resolved lazily: net_if_addrs is one getifaddrs(3) walk, while
    # net_if_stats runs per-NIC ioctls (network.py calls out the cost on a
    # host with hundreds of veths). A v4-only box -- the case this function
    # exists to fast-path -- has no candidate address and never pays it.
    stats = None

    for name, entries in addrs.items():
        for entry in entries:
            if entry.family != socket.AF_INET6:
                continue
            # Strip the %scope suffix reported on link-local (and, on
            # Windows, on global) addresses; without it the address fails to
            # parse and a real v6 host reads as having none.
            address = (entry.address or "").split("%")[0]
            try:
                parsed = ipaddress.ip_address(address)
            except ValueError:
                continue
            if parsed.is_loopback or parsed.is_link_local:
                continue
            if stats is None:
                try:
                    stats = psutil.net_if_stats()
                except Exception:
                    stats = {}
            iface = stats.get(name)
            if iface is not None and not iface.isup:
                break  # interface is down: no address on it counts
            return True
    return False


def _is_public_ip(parsed):
    """True if the address is a globally routable public IP.

    Rejects loopback, private (RFC1918 / ULA / CGNAT), link-local, multicast,
    reserved, unspecified, and IPv4-mapped IPv6 addresses. ip.fivenines.io
    returning any of these means the upstream is misconfigured (or hostile);
    we should not cache that as the host's "public IP".

    Uses ipaddress.is_global as the primary discriminator (it correctly
    flags CGNAT, ULA, loopback, doc-prefix, etc as non-global) and adds
    explicit multicast and IPv4-mapped-IPv6 rejections that is_global
    misses.
    """
    if not parsed.is_global:
        return False
    if parsed.is_multicast:
        return False
    if isinstance(parsed, ipaddress.IPv6Address) and parsed.ipv4_mapped is not None:
        return False
    return True


def _validate_ip(body, ipv6):
    """Return body if it parses as a public address of the expected family.

    Length is checked on the encoded BYTE length (not character count) so
    multibyte Unicode whitespace cannot smuggle a valid-looking IP through
    .strip() ("1.2.3.4" + "\u2003" * 57 is 64 chars but 178 bytes). The
    check happens before .strip() so trailing/leading padding is also caught.
    """
    if not body:
        return None
    if len(body.encode("utf-8", errors="replace")) > MAX_RESPONSE_BODY:
        return None
    candidate = body.strip()
    if not candidate:
        return None
    try:
        parsed = ipaddress.ip_address(candidate)
    except ValueError:
        return None
    expected_version = 6 if ipv6 else 4
    if parsed.version != expected_version:
        return None
    if not _is_public_ip(parsed):
        return None
    return candidate


class CustomHTTPSConnection(http.client.HTTPSConnection):
    def __init__(
        self, host, port=None, ipv6=False, timeout=5, error_level="error", **kwargs
    ):
        super().__init__(host, port, timeout=timeout, **kwargs)
        self.ipv6 = ipv6
        self.timeout = timeout
        # Level for per-address connect failures. get_ip drops it to debug
        # once this family is already known to be failing, so a host with no
        # IPv6 route does not log one line per candidate address per window.
        self.error_level = error_level

    def connect(self):
        resolver = DNSResolver(self.host)
        record_type = "AAAA" if self.ipv6 else "A"
        try:
            answers = resolver.resolve(record_type)
            if not answers:
                raise ConnectionError(
                    f"No DNS records found for {self.host} ({record_type})"
                )
        except Exception as e:
            raise ConnectionError(f"DNS resolution failed for {self.host}: {e}")

        address_failed = False
        for rdata in answers:
            ip = rdata.address
            af = socket.AF_INET6 if self.ipv6 else socket.AF_INET
            try:
                self.sock = socket.socket(af, socket.SOCK_STREAM)
                self.sock.settimeout(self.timeout)
                self.sock.connect((ip, self.port))
                self.sock = self._context.wrap_socket(
                    self.sock, server_hostname=self.host
                )
                if address_failed:
                    forget_after_connect_failure(self.host, resolver.used)
                return
            except OSError as e:
                address_failed = True
                if self.sock:
                    self.sock.close()
                log(f"Could not connect to {ip}: {e}", self.error_level)
                continue  # Try next IP

        # Every address failed (answers is never empty here): forget them
        # (#283), so the next window looks the name up again.
        forget_after_connect_failure(self.host, resolver.used)
        raise ConnectionError(
            f"Could not connect to {self.host} on port {self.port} with family {'IPv6' if self.ipv6 else 'IPv4'}"
        )


def _record_failure(cache):
    """Stamp the cache as failed at the current monotonic time."""
    cache["timestamp"] = _now()
    cache["ip"] = None
    cache["failures"] = cache.get("failures", 0) + 1


@debug("get_ip")
def get_ip(ipv6=False):
    cache = _ip_v6_cache if ipv6 else _ip_v4_cache
    age = _now() - cache["timestamp"]

    # Positive cache: short TTL, return the previously-fetched IP.
    if cache["ip"] is not None and age < POSITIVE_CACHE_TTL:
        return cache["ip"]

    # Negative cache: kicks in only after >=2 consecutive failures, with TTL
    # growing per the backoff schedule. The first failure falls through and
    # retries on the next call so transients self-heal in one tick.
    backoff = _negative_backoff(cache.get("failures", 0))
    if cache["ip"] is None and backoff > 0 and age < backoff:
        return None

    # Nothing to fetch over a family the host cannot source traffic on. This
    # is the v4-only container case: report no IPv6 without a DNS lookup, a
    # connect, or -- after the first one -- a log line. It still records a
    # failure, so the backoff schedule paces the re-check and a v6 address
    # added later is picked up within one window.
    if ipv6 and not _ipv6_configured():
        _log_failure(
            cache,
            "No routable IPv6 address on this host: skipping the IPv6 lookup "
            "for ip.fivenines.io",
            "no-ipv6",
        )
        _record_failure(cache)
        return None

    conn = None
    try:
        ssl_context = _get_ssl_context()

        # Once this family is already failing, per-address connect errors drop
        # to debug: the first failure said everything the operator needs.
        conn = CustomHTTPSConnection(
            "ip.fivenines.io",
            ipv6=ipv6,
            context=ssl_context,
            error_level="error" if _first_failure(cache) else "debug",
        )
        conn.request("GET", "")
        response = conn.getresponse()
        log(f"Status: {response.status}, Reason: {response.reason}", "debug")

        # Status check FIRST so non-200 responses (503/429/404 with HTML
        # error pages, often >64 bytes and possibly non-UTF-8) surface as
        # the actual HTTP status rather than as a generic "oversized body"
        # or "non-UTF-8 body" error.
        if response.status != 200:
            _log_failure(
                cache,
                f"ip.fivenines.io returned HTTP {response.status} {response.reason}",
                "http-status",
            )
            _record_failure(cache)
            return None

        # 200: validate the body. Cap the read so a misbehaving upstream
        # cannot force unbounded memory use or log amplification. Reading
        # past the cap is how we detect oversized bodies (otherwise a 1MB
        # body would just look like a 64-byte body via silent truncation).
        raw = response.read(MAX_RESPONSE_BODY * 4)
        if len(raw) > MAX_RESPONSE_BODY:
            _log_failure(
                cache,
                f"ip.fivenines.io returned oversized body ({len(raw)} bytes)",
                "oversized-body",
            )
            _record_failure(cache)
            return None
        # Strict UTF-8 decode so non-UTF-8 bytes are not silently dropped.
        try:
            body = raw.decode("utf-8")
        except UnicodeDecodeError:
            _log_failure(
                cache,
                f"ip.fivenines.io returned non-UTF-8 body ({len(raw)} bytes)",
                "non-utf8-body",
            )
            _record_failure(cache)
            return None

        log(f"Response body: {body}", "debug")

        ip = _validate_ip(body, ipv6=ipv6)
        if ip is None:
            family = "IPv6" if ipv6 else "IPv4"
            _log_failure(
                cache,
                f"ip.fivenines.io returned non-{family} body: {body[:64]!r}",
                "wrong-family-body",
            )
            _record_failure(cache)
            return None
        cache["timestamp"] = _now()
        cache["ip"] = ip
        cache["failures"] = 0
        cache["last_failure"] = None
        return ip
    except ConnectionError as e:
        _log_failure(cache, f"Unexpected error occurred: {e}", "connection")
        _record_failure(cache)
        return None

    except Exception as e:
        first = _first_failure(cache)
        _log_failure(cache, f"Unexpected error occurred: {e}", "unexpected")
        # The traceback is the expensive, noisy half: print it for the first
        # failure of an outage only, on the same rule as the log level above.
        # Best effort, as log() is: a stderr that cannot be written (a full
        # disk, a closed pipe) must not skip the backoff below (#439).
        if first:
            with contextlib.suppress(Exception):
                traceback.print_exc(file=sys.stderr)
        _record_failure(cache)
        return None
    finally:
        if conn:
            conn.close()
