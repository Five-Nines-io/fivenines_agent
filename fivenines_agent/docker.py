"""Docker container-state + metrics collector.

Emits ``data["docker"] = {"containers": {<full-64-hex-id>: {...}}}``, plus
``unread`` when Docker listed containers that are not in it (below).

Every container -- any status, from its FIRST sighting -- ships an unconditional
identity + state block (name, image, status, exit_code, oom_killed,
restart_count, started_at/finished_at, health). Running containers additionally
ship resource stats (CPU/memory/block-I/O/networks), but only once they were read
before (CPU percent needs a delta), so a running container's first tick is
state-only too; the first tick after it was started again has them without the
CPU figures. A figure Docker does not give is left out, never the container.
Every state is read first, the stats in what is left of the time: a running
container whose stats did not come in time ships its state alone, and is asked
before the others at the next tick.
This is the contract the fivenines-server DockerContainer ingester relies on;
see tests/fixtures/docker_contract_payload.json.

Failure vs empty are distinct signals:

- ``docker_metrics`` returns ``{"containers": {...}}`` on success. ``{}`` means
  GENUINELY zero containers -- the server may prune every row for the host.
- ``unread``, beside ``containers``: ``{<full id>: <name or None>}``, the
  containers Docker listed that this report does not describe (Docker answered
  an error for that one, or it is past ``_MAX_CONTAINERS``). They still exist:
  the server must not prune them. The key is absent when there is none. Past
  ``_MAX_UNREAD`` of them, ``unread_truncated`` is true and the server must
  prune nothing on that report. A container removed between the list and its
  read is in neither: it is gone.
- ``docker_metrics`` returns ``None`` (JSON ``"docker": null``) when collection
  fails (daemon unreachable, connect error, container-list error, the states not
  all read in time, not one container read). The server must never prune on
  this -- a daemon hiccup is not "all containers removed".

Known limitation: a container that starts and exits (or is ``--rm``'d) entirely
between two ticks is never observed. Capturing those needs the Docker events
API, which is a later phase.
"""

import itertools
import os
import threading
import time

from fivenines_agent.debug import debug, log
from fivenines_agent.scrub import log_safe

# docker (docker-py) is imported in the functions that use it: hosts without
# Docker never pay its memory.

# The rootful socket docker-py falls back to when DOCKER_HOST is unset.
DEFAULT_SOCKET_PATH = "/var/run/docker.sock"

# Per-request timeout for the Docker SDK. docker-py's default is 60s per API
# call, and one tick makes 1 list + a reload (and stats, for running
# containers) per container -- two wedged calls at the default already exceed
# the systemd watchdog (90s). 10 rather than 5: the one
# containers.list() per tick can legitimately take several seconds on a
# loaded daemon with a large container graveyard, and a too-tight timeout
# there would ship docker=null on every tick (frozen container rows) for as
# long as the load lasts. Three wedged calls still trip COLLECT_DEADLINE
# well under the watchdog.
CLIENT_TIMEOUT = 10

# Wall-clock budget for one collection pass. States not all read by then: None
# (a collection failure the server never prunes on) rather than a PARTIAL
# container map, which the server would read as the missing containers having
# been removed. The stats have what is left of it: past it none is asked, and
# the map ships. Every call is CLIENT_TIMEOUT-bounded and the time is looked at
# before each one that can be slow, so a pass ends at most ~2 calls later,
# comfortably under the 90s watchdog alongside the other collectors.
COLLECT_DEADLINE = 25

# Docker answers a stats request in some milliseconds from 24.0.7 on. Before, it
# answers all those that wait together, once a second. So after an answer that
# took _SLOW_ANSWER seconds, the next _AT_ONCE are asked together.
#
# They share this thread's client: of its requests.Session a request only reads
# the settings, and the cookies and the pool of connections have their locks.
# That pool keeps 10 connections, whatever the endpoint: with more at once,
# urllib3 closes the others and writes a warning for each.
_SLOW_ANSWER = 0.5
_AT_ONCE = 10

# Per-thread cached client. The collection loop and the image-inventory
# uploader thread both call get_docker_client; docker-py rides on a
# requests.Session, so each thread keeps its own client rather than sharing
# one. Rebuilding per call paid a client construction PLUS an API version
# negotiation round-trip (docker-py resolves the server version on first use
# with version=None) on every tick, and the old client's connection pool was
# abandoned to the GC.
_local = threading.local()


def _client_key(socket_url):
    """Cache key: the inputs that change which endpoint we would dial."""
    return (
        socket_url,
        os.environ.get("DOCKER_HOST"),
        os.environ.get("XDG_RUNTIME_DIR"),
    )


def invalidate_docker_client():
    """Drop this thread's cached client so the next call reconnects fresh.
    Called after daemon-level failures; requests would reconnect transparently
    for most errors, but a full rebuild also re-runs socket resolution (the
    daemon may have moved, e.g. rootless restart with a new XDG dir)."""
    client = getattr(_local, "client", None)
    _local.client = None
    _local.client_key = None
    if client is not None:
        try:
            client.close()
        except Exception:
            pass  # nosec B110  # best-effort close of a client that is being discarded


# Per-tick container cap. Running containers are always kept first; the rest are
# taken newest-first (by Created). Bounds the payload on hosts with a large
# graveyard of exited containers.
_MAX_CONTAINERS = 500

# The most containers `unread` names; past it, `unread_truncated`.
_MAX_UNREAD = 500

# Docker serializes the Go zero time for a never-set State timestamp as this
# exact string (a "created" container has never started/finished). Normalized
# to null so the server does not read it as a real 1-CE date.
_ZERO_TIMESTAMP = "0001-01-01T00:00:00Z"

# What the next CPU figures of each container are computed from: {"started_at",
# "cpu_stats"}, the start of the run it is of and the counters then read. {} for
# a container read before that has ended since (_prune_previous_stats).
previous_stats = {}

# The states, in Docker's list, of a container whose run goes on.
_ALIVE = ("running", "paused")

# The containers whose last read failed, in whole or for their stats (_say_failing).
_failing = set()

# When the stats of each container were last asked, as a rank: the lowest goes
# first. Asked, not read: one that never answers must not go first for ever.
_asked: dict[str, int] = {}
_ranks = itertools.count(1)

# Process-once guard for the container-cap warning (avoids per-tick log spam on
# a host that is chronically over the cap).
_cap_logged = False


def rootless_socket_url():
    """unix:// URL for $XDG_RUNTIME_DIR/docker.sock when that is the only socket
    available, else None.

    docker.from_env() reads DOCKER_HOST but has NO XDG_RUNTIME_DIR fallback, so
    without this a rootless host whose operator never exported DOCKER_HOST
    resolves to /var/run/docker.sock and fails to connect -- while the permission
    probe (which does check XDG) reports the docker capability AVAILABLE. That
    split is worse than either behaviour alone: the collector is gated on a
    capability that lies. Returning None for every other case keeps
    docker.from_env() in charge, so DOCKER_HOST + its TLS env vars
    (DOCKER_TLS_VERIFY, DOCKER_CERT_PATH) behave exactly as before."""
    if os.environ.get("DOCKER_HOST"):
        return None  # from_env handles it, including the TLS env vars
    if os.path.exists(DEFAULT_SOCKET_PATH):
        return None  # rootful socket present: the normal path
    xdg = os.environ.get("XDG_RUNTIME_DIR")
    if not xdg:
        return None
    # Joined POSIX-style on purpose, not with os.path.join: a Docker unix socket
    # path is always POSIX, and ntpath.join would produce
    # "/run/user/1000\\docker.sock" when the suite runs on Windows.
    candidate = f"{xdg.rstrip('/')}/docker.sock"
    if not os.path.exists(candidate):
        return None
    return f"unix://{candidate}"


def unix_socket_path(endpoint):
    """The socket file docker-py opens for endpoint, or None for another kind.

    The permission probe asks this so that it checks the file the collector
    would open, read the way docker-py reads it, not a guess (#331):
    docker.utils.parse_host, then UnixHTTPAdapter's own rule, which puts a
    "/" in front of a path without one. So 'unix://var/run/docker.sock', the
    server's old default, opens /var//run/docker.sock (docker-py reads the
    host part as the first path component, lowercased); the probe read it as
    the RELATIVE path var/run/docker.sock and, run from a user install's home
    directory, kept Docker blocked while the collector could connect. None
    for a tcp/ssh/npipe endpoint, which has no socket file. Raises
    docker.errors.DockerException for an endpoint docker-py refuses (a bare
    path such as '/var/run/docker.sock' among them), which the collector then
    cannot open either, and for 'unix:///': parse_host makes it "http+unix:",
    which docker-py's client does not read as a socket at all. parse_host also
    raises ValueError (a port that is not a number or out of range, a broken
    IPv6 address): the caller must catch every exception.
    """
    import docker

    base_url = docker.utils.parse_host(endpoint, docker.constants.IS_WINDOWS_PLATFORM)
    if not base_url.startswith("http+unix:"):
        return None
    if not base_url.startswith("http+unix://"):
        raise docker.errors.DockerException("no socket path in a unix endpoint")
    path = base_url.removeprefix("http+unix://")
    return path if path.startswith("/") else f"/{path}"


def get_docker_client(socket_url=None):
    import docker

    key = _client_key(socket_url)
    cached = getattr(_local, "client", None)
    if cached is not None and getattr(_local, "client_key", None) == key:
        return cached
    # Endpoint inputs changed (or first call): drop any stale client first.
    invalidate_docker_client()
    try:
        if socket_url:
            client = docker.DockerClient(base_url=socket_url, timeout=CLIENT_TIMEOUT)
        else:
            rootless = rootless_socket_url()
            if rootless:
                log(f"Connecting to rootless Docker socket {rootless}", "debug")
                client = docker.DockerClient(base_url=rootless, timeout=CLIENT_TIMEOUT)
            else:
                client = docker.from_env(timeout=CLIENT_TIMEOUT)
    except (docker.errors.DockerException, ValueError) as e:  # a port, an address
        # docker-py quotes an endpoint it refuses: one with an "@" can hold a
        # password, so then only the kind of error is said.
        endpoint = socket_url or os.environ.get("DOCKER_HOST") or ""
        reason = type(e).__name__ if "@" in endpoint else log_safe(e)
        log(f"Error connecting to Docker daemon: {reason}", "error")
        return None
    _local.client = client
    _local.client_key = key
    return client


def _clean_name(name):
    """Container name without Docker's leading slash."""
    if not name:
        return None
    return name.lstrip("/")


def _listed_name(attrs):
    """The name Docker's LIST gives a container, or None. ``Names`` also holds
    the aliases of legacy links ("/other/alias"): never the container's own."""
    names = attrs.get("Names") if isinstance(attrs, dict) else None
    for name in names if isinstance(names, list) else ():
        own = name.lstrip("/") if isinstance(name, str) else ""
        if own and "/" not in own:
            return own
    return None


def _normalize_timestamp(value):
    """Pass a Docker RFC3339 timestamp through untouched, mapping the Go
    zero-value (and any empty value) to None."""
    if not value or value == _ZERO_TIMESTAMP:
        return None
    return value


def _health(state):
    """Health status from a HEALTHCHECK, or None when none is defined.

    Null means "not applicable" (no HEALTHCHECK), never a good/bad signal.
    """
    health = state.get("Health")
    if not isinstance(health, dict):
        return None
    return health.get("Status")


def _image_tags_and_digests(client, image_id, cache):
    """Tags + repo digests for an image, fetched once per image id per tick.

    Containers share images, so the fetch is memoized by image id. A missing
    image (deleted mid-tick) yields empty lists rather than crashing the entry.
    """
    if image_id in cache:
        return cache[image_id]

    result = {"image_tags": [], "image_repo_digests": []}
    try:
        image = client.images.get(image_id)
        result["image_tags"] = image.tags or []
        result["image_repo_digests"] = image.attrs.get("RepoDigests", []) or []
    except Exception as e:
        log(
            f"Error fetching Docker image metadata for {image_id}: {log_safe(e)}",
            "error",
        )

    cache[image_id] = result
    return result


def _image_metadata(attrs, config, client, cache):
    """Identity of the image backing a container.

    ``image`` is the tag as written (Config.Image), so it survives an image
    being retagged; ``image_id`` is the resolved digest the container runs.
    Tags/digests are kept for back-compat and come from the (cached) image
    object.
    """
    image_id = attrs.get("Image")
    tags_digests = _image_tags_and_digests(client, image_id, cache)
    return {
        "image": config.get("Image") or image_id,
        "image_id": image_id,
        "image_tags": tags_digests["image_tags"],
        "image_repo_digests": tags_digests["image_repo_digests"],
    }


def _block_io(stats):
    """Cumulative (read, write) block-I/O bytes, or None when unavailable.

    Sums ``blkio_stats.io_service_bytes_recursive`` by op, case-insensitively:
    cgroup v1 reports "Read"/"Write", cgroup v2 reports "read"/"write". Returns
    None when the list is absent/empty so the server does not chart fake zero
    I/O on runtimes without blkio accounting.
    """
    entries = (stats.get("blkio_stats") or {}).get("io_service_bytes_recursive")
    if not entries:
        return None

    read = 0
    write = 0
    for item in entries:
        op = (item.get("op") or "").lower()
        value = item.get("value") or 0
        if op == "read":
            read += value
        elif op == "write":
            write += value
    return read, write


# Each figure of the stats block that is computed: from this sample and the prior one.
_FIGURES = {
    "cpu_percent": lambda stats, prev: calculate_cpu_percent(stats, prev),
    "memory_percent": lambda stats, prev: calculate_memory_percent(stats),
    "memory_usage": lambda stats, prev: calculate_memory_usage(stats),
    "memory_limit": lambda stats, prev: stats["memory_stats"]["limit"],
    "cpu_kernelmode_percent": lambda stats, prev: _cpu_usage_percent(
        stats, prev, "usage_in_kernelmode"
    ),
    "cpu_usermode_percent": lambda stats, prev: _cpu_usage_percent(
        stats, prev, "usage_in_usermode"
    ),
}


def _computed_stats(stats, prev):
    """The running-container stats block, computed against the prior sample
    (empty: no CPU figure).

    A figure Docker gave no number for is left out: ``memory_stats`` has no
    ``usage`` nor ``limit`` on a host whose kernel does not account containers'
    memory, and a container that stopped after its inspect answers without
    ``system_cpu_usage``.
    """
    cpu_stats = stats.get("cpu_stats") or {}
    data = {
        "pids_stats": stats.get("pids_stats", {}),
        "cpu_throttling": cpu_stats.get("throttling_data", {}),
        "online_cpus": cpu_stats.get("online_cpus"),
    }
    for key, figure in _FIGURES.items():
        try:
            data[key] = figure(stats, prev)
        except (AttributeError, KeyError, TypeError, ZeroDivisionError):
            continue

    block = _block_io(stats)
    if block is not None:
        data["block_read_bytes"], data["block_write_bytes"] = block

    # Networks key is not always defined.
    if stats.get("networks"):
        data["networks"] = stats["networks"]

    return data


def _went_back(stats, prev):
    """Whether the CPU counter is under the prior sample's: it is another run's."""
    try:
        now, before = (
            sample["cpu_stats"]["cpu_usage"]["total_usage"] for sample in (stats, prev)
        )
        return now < before
    except (KeyError, TypeError):
        return False


def _merge_stats(entry, cid, stats):
    """Attach the stats block to a running container's entry when it was read
    before, and record this sample for the next tick's delta.

    Docker counts from 0 at each start: without a sample of this very run the
    CPU figures are left out. The run is told by the start the inspect gave,
    and, for a container started again since that inspect, by a counter that
    went back. Not seen: one whose new run already used more CPU than the
    sample says, whose CPU figures are then too low, for this tick alone: the
    next inspect gives the new start.
    """
    started_at = entry["started_at"]
    prev = previous_stats.get(cid)
    if prev is not None:
        same_run = prev.get("started_at") == started_at and not _went_back(stats, prev)
        entry.update(_computed_stats(stats, prev if same_run else {}))
    previous_stats[cid] = {
        "started_at": started_at,
        "cpu_stats": stats.get("cpu_stats"),
    }


def _say_failing(cid, message):
    """Log what one container's read failed on: an error once, then debug until
    it is read whole again. One Docker cannot describe stays so for months."""
    log(message, "debug" if cid in _failing else "error")
    _failing.add(cid)


def _of_one_container(error):
    """Whether an error is about ONE container: Docker answered it, or its
    answer cannot be used. An answer of docker-py's (APIError) and one that is
    not JSON are RequestExceptions too; the others are transport failures (a
    read timeout, a daemon that dies), the daemon's own."""
    import docker
    import requests

    its_own = (docker.errors.APIError, requests.exceptions.InvalidJSONError)
    return isinstance(error, its_own) or not isinstance(
        error, requests.exceptions.RequestException
    )


def _build_entry(attrs, client, cache):
    """One container's identity + state block, from its full inspect attrs."""
    state = attrs.get("State") or {}
    config = attrs.get("Config") or {}
    return {
        "name": _clean_name(attrs.get("Name")),
        **_image_metadata(attrs, config, client, cache),
        "status": state.get("Status"),
        "exit_code": state.get("ExitCode", 0),
        "oom_killed": state.get("OOMKilled", False),
        "restart_count": attrs.get("RestartCount", 0),
        "started_at": _normalize_timestamp(state.get("StartedAt")),
        "finished_at": _normalize_timestamp(state.get("FinishedAt")),
        "health": _health(state),
    }


def _stats_of(containers):
    """What Docker answers for the stats of each, or the exception, asked
    together: the first on this thread. Shorter than `containers` when a thread
    could not start. Every thread has ended."""
    answers = [None] * len(containers)

    def ask(at):
        try:
            answers[at] = containers[at].stats(stream=False, one_shot=True)
        except Exception as e:
            answers[at] = e

    threads = []
    for at in range(1, len(containers)):
        thread = threading.Thread(
            target=ask, args=(at,), name="docker-stats", daemon=True
        )
        try:
            thread.start()
        except RuntimeError:
            break
        threads.append(thread)
    ask(0)
    for thread in threads:
        thread.join()
    return answers[: len(threads) + 1]


def _add_stats(running, entries, deadline):
    """Add to `entries` the stats of the running containers, the ones asked
    longest ago first, until the deadline or a transport failure: the others
    keep their state alone. One removed meanwhile leaves `entries`."""
    import docker

    waiting = sorted(running, key=lambda container: _asked.get(container.id, 0))
    at_once = 1
    while waiting and time.monotonic() <= deadline:
        started = time.monotonic()
        answers = _stats_of(waiting[:at_once])
        slow = time.monotonic() - started >= _SLOW_ANSWER
        at_once = _AT_ONCE if slow else 1
        lost = None
        for container, answer in zip(waiting, answers):
            cid = container.id
            _asked[cid] = next(_ranks)
            try:
                if isinstance(answer, Exception):
                    raise answer
                _merge_stats(entries[cid], cid, answer)
            except docker.errors.NotFound:
                log(f"Docker container {cid} vanished, skipping", "debug")
                del entries[cid]
            except Exception as e:
                if not _of_one_container(e):
                    lost = cid, log_safe(e)
                    continue
                _say_failing(
                    cid,
                    f"Docker container {cid}: stats not read, its state is "
                    f"sent without them: {log_safe(e)}",
                )
            else:
                _failing.discard(cid)
        del waiting[: len(answers)]
        if lost:
            cid, error = lost
            _say_failing(
                cid,
                f"Docker transport error on the stats of container {cid}: {error}; "
                f"{len(waiting)} more not asked, the states are sent",
            )
            invalidate_docker_client()
            return
    if waiting:
        log(
            f"Docker: no time left for the stats of {len(waiting)} of "
            f"{len(running)} running containers, asked first next time",
            "debug",
        )


def _cap_containers(containers):
    """The containers to read, at most _MAX_CONTAINERS (running ones first, then
    the newest non-running ones), and the ones left out. Logs once per process
    when the cap actually bites."""
    global _cap_logged
    if len(containers) <= _MAX_CONTAINERS:
        return containers, []

    def created(container):
        return (container.attrs or {}).get("Created") or 0

    running = [c for c in containers if (c.attrs or {}).get("State") == "running"]
    others = sorted(
        (c for c in containers if (c.attrs or {}).get("State") != "running"),
        key=created,
        reverse=True,
    )
    ranked = running + others
    capped = ranked[:_MAX_CONTAINERS]

    if not _cap_logged:
        log(
            f"Docker container count {len(containers)} exceeds cap "
            f"{_MAX_CONTAINERS}; collecting {len(capped)} "
            f"({len(running)} running prioritized)",
            "info",
        )
        _cap_logged = True

    return capped, ranked[_MAX_CONTAINERS:]


def _prune_previous_stats(containers):
    """Drop what is kept of the containers Docker no longer lists, in _failing
    and _asked too, and the sample of each one that has ended: only the mark
    that it was read before stays, so that it has its memory, disk and network
    figures as soon as it runs again. At every listing: a pass that fails later
    must not keep the ones of containers long gone."""
    states = {c.id: (c.attrs or {}).get("State") for c in containers}
    _failing.intersection_update(states)
    for cid in _asked.keys() - states.keys():
        del _asked[cid]
    for cid in list(previous_stats):
        if cid not in states:
            del previous_stats[cid]
        elif states[cid] not in _ALIVE:
            previous_stats[cid] = {}


def _read_containers(socket_url=None):
    """Collect every container's state, then the stats of the running ones.

    Returns two dicts keyed by full container id on success: the entries, and
    the name (or None) of each container listed but not read. Both empty means
    genuinely zero containers. None when the daemon is unreachable, the listing
    fails, the states are not all read in time or no container could be read --
    the signal the server must never prune on.
    """
    import docker

    client = get_docker_client(socket_url)
    if client is None:
        return None

    try:
        # One list call, sparse: doing the per-container inspect ourselves (via
        # reload()) isolates a NotFound race to that container instead of
        # raising out of the whole list, at the same API cost.
        containers = client.containers.list(all=True, sparse=True)
    except Exception as e:
        log(f"Error listing Docker containers: {log_safe(e)}", "error")
        # Rebuild the client next call: the daemon may have restarted or the
        # socket may have moved, and a fresh client re-runs endpoint resolution.
        invalidate_docker_client()
        return None

    _prune_previous_stats(containers)
    containers, left_out = _cap_containers(containers)

    deadline = time.monotonic() + COLLECT_DEADLINE
    entries = {}
    unread = {}
    running = []
    image_cache = {}
    for container in containers:
        if time.monotonic() > deadline:
            # A partial map must never ship: the server prunes containers
            # missing from a dict payload, so a slow daemon would read as a
            # mass container removal. None is the never-prune failure signal.
            log(
                f"Docker collection exceeded {COLLECT_DEADLINE}s budget after "
                f"{len(entries)} of {len(containers)} containers; "
                "reporting collection failure",
                "error",
            )
            return None
        cid = container.id
        # The list's own fields, its name among them: reload() replaces them.
        listed = container.attrs
        try:
            container.reload()
            if time.monotonic() > deadline:
                # Re-check between the reload and the image inspect: each is
                # CLIENT_TIMEOUT-bounded.
                log(
                    f"Docker collection exceeded {COLLECT_DEADLINE}s budget "
                    f"after {len(entries)} of {len(containers)} containers; "
                    "reporting collection failure",
                    "error",
                )
                return None
            entry = _build_entry(container.attrs or {}, client, image_cache)
        except docker.errors.NotFound:
            log(f"Docker container {cid} vanished during collection, skipping", "debug")
            continue
        except Exception as e:
            if _of_one_container(e):
                # Per-item isolation: say it is there but unread, keep the rest.
                _say_failing(
                    cid, f"Error collecting Docker container {cid}: {log_safe(e)}"
                )
                unread[cid] = _listed_name(listed)
                continue
            # Transport-level failure (read timeout on a wedged container, the
            # daemon dying mid-pass): the daemon side is sick, not this one
            # container, and the next ones would wait as long.
            # Same contract as the deadline bail above: None, never partial.
            # With the old 60s per-call default this path effectively never
            # fired (the call blocked into the watchdog instead); the tighter
            # CLIENT_TIMEOUT makes it reachable, so it must be honest.
            log(
                f"Docker transport error on container {cid}: {log_safe(e)}; "
                "reporting collection failure",
                "error",
            )
            invalidate_docker_client()
            return None
        entries[cid] = entry
        # The inspect is let go: of 500 it is some MB.
        container.attrs = listed
        if entry["status"] == "running":
            running.append(container)
        else:
            _failing.discard(cid)

    _add_stats(running, entries, deadline)

    if unread and not entries:
        # Not one was read, each said above: Docker's failure, not theirs.
        return None

    for container in left_out:
        unread[container.id] = _listed_name(container.attrs)

    return entries, unread


def _cpu_usage_percent(stats, previous_stats, key):
    cpu_delta = (
        stats["cpu_stats"]["cpu_usage"][key]
        - previous_stats["cpu_stats"]["cpu_usage"][key]
    )
    system_delta = (
        stats["cpu_stats"]["system_cpu_usage"]
        - previous_stats["cpu_stats"]["system_cpu_usage"]
    )
    if system_delta > 0.0 and cpu_delta > 0.0:
        return (cpu_delta / system_delta) * 100.0
    return 0.0


def calculate_cpu_percent(stats, previous_stats):
    return _cpu_usage_percent(stats, previous_stats, "total_usage")


# From https://docs.docker.com/reference/cli/docker/container/stats/#description
# On Linux, the Docker CLI reports memory usage by subtracting cache usage from the total memory usage.
# The API does not perform such a calculation but rather provides the total memory usage and the amount
# from the cache so that clients can use the data as needed. The cache usage is defined as the value
# of total_inactive_file field in the memory.stat file on cgroup v1 hosts.
# On Docker 19.03 and older, the cache usage was defined as the value of cache field.
# On cgroup v2 hosts, the cache usage is defined as the value of inactive_file field.


def calculate_memory_percent(stats):
    if stats["memory_stats"]["stats"].get("total_inactive_file"):
        return (
            (
                stats["memory_stats"]["usage"]
                - stats["memory_stats"]["stats"]["total_inactive_file"]
            )
            / stats["memory_stats"]["limit"]
            * 100.0
        )
    if stats["memory_stats"]["stats"].get("inactive_file"):
        return (
            (
                stats["memory_stats"]["usage"]
                - stats["memory_stats"]["stats"]["inactive_file"]
            )
            / stats["memory_stats"]["limit"]
            * 100.0
        )
    return stats["memory_stats"]["usage"] / stats["memory_stats"]["limit"] * 100.0


def calculate_memory_usage(stats):
    if stats["memory_stats"]["stats"].get("total_inactive_file"):
        return (
            stats["memory_stats"]["usage"]
            - stats["memory_stats"]["stats"]["total_inactive_file"]
        )
    if stats["memory_stats"]["stats"].get("inactive_file"):
        return (
            stats["memory_stats"]["usage"]
            - stats["memory_stats"]["stats"]["inactive_file"]
        )
    return stats["memory_stats"]["usage"]


@debug("docker_metrics")
def docker_metrics(socket_url=None, **_kwargs):
    # Extra kwargs are accepted but ignored so a new server-side config key
    # nested under config["docker"] cannot make this raise TypeError on older
    # agents (collectors.py splats config["docker"] as **kwargs). Matches the
    # systemd.py / ceph.py precedent; docker.py was the odd one out. The image
    # inventory feature deliberately uses a TOP-LEVEL config key instead of
    # nesting here, but this guard closes the trap regardless.
    read = _read_containers(socket_url)
    if read is None:
        return None
    containers, unread = read
    block = {"containers": containers}
    if unread:
        block["unread"] = dict(itertools.islice(unread.items(), _MAX_UNREAD))
    if len(unread) > _MAX_UNREAD:
        block["unread_truncated"] = True
    return block
