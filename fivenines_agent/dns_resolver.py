import threading

import dns.exception
import dns.resolver

from fivenines_agent.debug import log

# Lazily-built module resolver with an in-memory cache that honors record TTLs.
# The default dns.resolver.resolve() path has NO cache, so every POST paid a
# fresh DNS round-trip (and up to `lifetime` of latency on a slow resolver).
# Built lazily inside resolve() so a host with a broken resolver config
# surfaces the existing logged failure instead of an import-time crash.
# Forgotten after any failure (_forget_resolver), so the next lookup re-reads
# the system's DNS servers instead of keeping a snapshot that may be wrong.
_resolver = None
# Held to publish a new resolver and to clear one only if it is still current
# (forget_after_connect_failure), so neither drops a resolver another thread
# just built.
_resolver_lock = threading.Lock()


def _get_resolver():
    global _resolver
    resolver = _resolver
    if resolver is None:
        with _resolver_lock:
            resolver = _resolver
            if resolver is None:
                resolver = dns.resolver.Resolver()
                resolver.cache = dns.resolver.Cache()
                _resolver = resolver
    # The local, never the global again: the synchronizer, collection and
    # uploader threads share it, and another thread's _forget_resolver() may
    # have reset it since the check.
    return resolver


def _forget_resolver():
    """Drop the resolver: its cache AND its snapshot of the system's DNS servers.

    Resolver() reads the system's DNS servers once. A snapshot taken before the
    network was up stays wrong for good: on Windows, dnspython stores an EMPTY
    server list without complaint (it raises NoResolverConfiguration only for
    an empty resolv.conf), so an agent the SCM started before DHCP had given the
    machine a DNS server failed every lookup at once, with no query sent ("All
    nameservers failed to answer the query ... IN A: " naming no server), until
    the service was restarted. The same holds for servers changed since (a DHCP
    renewal, a VPN). The cache goes with it: dnspython caches NEGATIVE results
    too, so one captive-portal answer at boot or a single spoofed UDP packet
    would otherwise be served from cache: an NXDOMAIN / empty answer with no SOA
    for 300s since dnspython 2.9.1 (NEGATIVE_TTL_WITHOUT_SOA; before, for the
    life of the process), one with an SOA for that SOA's minimum. A failure
    therefore costs one re-read of the system configuration and one fresh
    lookup on the next attempt; only two names ever live in the cache.
    """
    global _resolver
    _resolver = None


def forget_after_connect_failure(host, resolver=None):
    """Drop the resolver after a connect or TLS handshake failed on an address
    it gave for *host* (#283).

    A lookup that succeeds is cached for its TTL, which dnspython does not
    cap: a well-formed but wrong answer (a captive portal or guest network at
    boot, a hijacking or split-horizon resolver, an address change seen late)
    was reused on every reconnect until it expired, every connect or handshake
    failing the same way, and only a restart got the agent out sooner. The
    snapshot of the system's DNS servers goes too (_forget_resolver): the
    servers that gave the wrong answer may be the boot network's.

    Cost: one fresh lookup on the next connect, and only after a connect
    failed. An API that answers, even an error status, keeps its connection
    and never reaches here; one that accepts no connection already costs a
    connect timeout per attempt, beside which a lookup the system resolver
    answers from its own cache is nothing.

    *resolver* is the one that gave the address (DNSResolver.used): a newer
    one, built after another thread forgot it, is kept, so a late failure on
    a stale answer never throws away the lookup that recovered (checked and
    cleared under _resolver_lock).
    """
    global _resolver
    with _resolver_lock:
        if resolver is not None and _resolver is not resolver:
            return
        _resolver = None
    log(f"Forgetting the DNS answers for {host} after a failed connect", "debug")


class DNSResolver:
    def __init__(self, host):
        self.host = host
        # The module resolver the last successful resolve() went through,
        # for forget_after_connect_failure.
        self.used = None

    def resolve(self, record_type, timeout=5.0):
        try:
            # Inside the try: Resolver() raises NoResolverConfiguration (a
            # DNSException) when resolv.conf lists no server.
            resolver = _get_resolver()
            answers = resolver.resolve(self.host, record_type, lifetime=timeout)
            self.used = resolver
            return answers
        except dns.exception.DNSException as e:
            log(f"DNS error resolving {self.host} {record_type}: {e}")
            _forget_resolver()
            return None
