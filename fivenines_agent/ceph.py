"""Ceph cluster monitoring collector.

Multi-cluster and list-driven (like the SNMP collector): config provides a list
of clusters, each polled independently and reported keyed by its fsid. The agent
NEVER deduplicates across hosts -- it emits one entry per configured cluster and
the backend arbitrates by fsid (see the backend cluster-scope contract:
plus-complet > arrivee-serveur > plus petit machine_id).

Per cluster, every tick (cached per (cluster, command) for CACHE_TTL):
    ceph status -f json    -> health, mon quorum, osd counts, pg states, fsid,
                              client io, recovery/rebalance progress, nearfull/full
    ceph df -f json        -> raw capacity + per-pool usage
    ceph osd tree -f json  -> best-effort per-host OSD count
    ceph osd perf -f json  -> per-OSD commit/apply latency
    ceph osd df -f json    -> per-OSD fullness (bytes + utilization)

The status/df surfaces above the "raw capacity" line are the v1 (1.9.0) shape;
io/recovery/osd_fullness/pools + the two per-OSD commands are the v2 (1.13.0)
extension. Every v2 field is additive and independently isolated: a new command
failing leaves its *_ok flag False and value None without touching the core
sections, and the server presence-guards every key so an older agent (which
omits them entirely) keeps ingesting bit-identically.

Auth: a least-privilege cephx keyring (client.fivenines, caps mon 'allow r'
mgr 'allow r'), invoked explicitly with --name/--keyring. No sudo by default.
On a Proxmox VE node, whose ceph.conf this account cannot read, ceph is pointed
at the copy the installer writes (see PVE_CONF_NAME).

Reachability and health are reported as DATA (collection.reachable +
health.status), not via the capability gate: a cluster outage must surface as a
red metric, not make the collector vanish for the 5-minute reprobe window.
"""

import json
import os
import re
import shutil
import subprocess
import time

from fivenines_agent.bounded import WorkerTimeout, call_bounded
from fivenines_agent.cache import TTLCache
from fivenines_agent.debug import log
from fivenines_agent.env import config_dir
from fivenines_agent.logs import redact_excerpt
from fivenines_agent.subprocess_utils import get_clean_env


CONNECT_TIMEOUT = 5  # seconds, --connect-timeout passed to the ceph CLI
SUBPROCESS_TIMEOUT = 15  # seconds, hard subprocess kill (a wedged mon can hang)
CACHE_TTL = 30  # seconds, per (cluster, command)

# Per-cluster wall-clock budget. Collectors run serially in the main loop and
# ceph failures are not cached (a persistently-down cluster is retried every
# tick), so a wedged mon would otherwise block the tick for up to 5 commands x
# SUBPROCESS_TIMEOUT per cluster. Once this many seconds have elapsed for a
# cluster, the enrichment tail (df/tree/perf/osd df) is shed with its *_ok flag
# left False -- capping the worst case near the v1 3-command budget so a
# multi-cluster host cannot blow past the server's offline window. status is
# core (drives reachability) and always runs regardless.
ENRICHMENT_DEADLINE = 30  # seconds

# Per-cluster emission caps. pools is small in practice; the per-OSD arrays can
# be large on a big cluster, so they are capped harder. A hit sets the matching
# *_truncated flag so the server can skip that section (honesty over partial
# data) rather than ingest a silently-clipped list.
POOLS_CAP = 200
OSD_CAP = 2048

# Leading integer of a health-check summary message ("3 nearfull osd(s)" -> 3).
# ASCII [0-9] (not \d) so a Unicode digit in an odd locale cannot slip through
# the codebase's ASCII-only rule.
_LEADING_INT = re.compile(r"\s*([0-9]+)")

# Ceph on Proxmox VE (fivenines_server#3011): /etc/ceph/ceph.conf links to
# /etc/pve/ceph.conf, which pmxcfs serves root:www-data 0640, so the agent's
# account cannot read it (and the www-data group also reads the nodes' TLS
# private keys: no way out). The system installers copy, as root, what a client
# reads (fsid, monitors, auth_* and ms_* settings, never a keyring path) into
# the config directory under this name, at every install and update
# (write_pve_ceph_conf in fivenines_common.sh). The agent passes that copy with
# -c when the server sends no conf path and the default one cannot be read.
PVE_CONF_NAME = "pve_ceph.conf"
DEFAULT_CONF = "/etc/ceph/ceph.conf"

# Prefixed to the error of a cluster polled through that copy: a copy older
# than a change of monitors fails as an unreachable cluster, and only a new
# install or update rewrites it.
PVE_CONF_HINT = (
    "ceph read {}, the copy of /etc/pve/ceph.conf the agent installer wrote; "
    "if the Ceph monitors changed since, run the agent update again"
)

# The error message cap _run_ceph applies to ceph's stderr, kept with the hint.
ERROR_MESSAGE_MAX = 500
# On a PVE node DEFAULT_CONF links into pmxcfs, a FUSE file system: a pmxcfs
# that is up but deadlocked never answers, and a stat of it on the collection
# loop would hold it past the systemd watchdog. Asked on a worker abandoned
# after this many seconds; while one is still blocked none other starts, and
# the default config reads as unreadable (the copy is used, which ceph reads
# without touching pmxcfs).
DEFAULT_CONF_CHECK_TIMEOUT = 2
_stalled_access = None

_cache = TTLCache()


def ceph_metrics(clusters=None, **_):
    """Poll all configured Ceph clusters.

    Entry point dispatched from COLLECTORS (pass_kwargs=True): the config dict
    {"clusters": [...]} is unpacked, so this receives clusters=[...]. **_ absorbs
    any future top-level config key so a forward-compatible backend addition
    cannot crash (and blank) the whole collector on an older agent.

    Returns {"clusters": [<per-cluster dict>, ...]} or None when there is
    nothing to do.
    """
    if not clusters:
        return None
    if not shutil.which("ceph"):
        log("ceph not found in PATH, skipping Ceph collection", "error")
        return None

    # Per-cluster isolation: one malformed entry or one unexpected field type
    # must not blank every other cluster. The registry try/except wraps the
    # whole collector, so without this loop a single raise would lose all
    # clusters for the tick. Each cluster degrades to an error result instead.
    # NOTE (v1.5): clusters are polled serially; a wedged mon costs up to
    # SUBPROCESS_TIMEOUT per command. For many-cluster hosts, mirror snmp.py's
    # ThreadPoolExecutor. Single/few-cluster hosts (the common case) are fine.
    results = []
    for cluster in clusters:
        if not isinstance(cluster, dict):
            log("ceph: ignoring non-dict cluster config: {!r}".format(cluster), "error")
            continue
        try:
            results.append(_poll_cluster(cluster))
        except Exception as e:
            name = cluster.get("name") or "ceph"
            log("ceph: unexpected error polling cluster {}: {}".format(name, e), "error")
            result = _empty_result(name)
            result["collection"]["error"] = {"type": "unknown", "message": str(e)}
            results.append(result)
    return {"clusters": results}


def _poll_cluster(cluster):
    """Poll one cluster and build its contract payload.

    status drives reachability + most metrics (health, mon, osd, pg, io,
    recovery, osd_fullness) and always runs. df, osd tree, osd perf and osd df
    are the enrichment tail: each is partial and independently isolated (a
    failure leaves that command's *_ok flag False and its value None without
    making the whole cluster unreachable), and each is skipped once the
    per-cluster ENRICHMENT_DEADLINE passes so a wedged mon cannot block the
    serial main loop for the full 5 x SUBPROCESS_TIMEOUT.
    """
    name = cluster.get("name") or "ceph"
    pve_conf = _pve_conf(cluster)
    base = _base_args(cluster, pve_conf)
    result = _empty_result(name)
    deadline = time.monotonic() + ENRICHMENT_DEADLINE

    status, error = _run_ceph_cached(base, ["status"], name)
    if error:
        # fsid stays None here: an unreachable/auth-broken cluster cannot report
        # its own fsid. The result still carries configured_name, and the host
        # carries machine_id, so the backend attributes the error at the host
        # level keyed by (machine_id, configured_name) rather than by fsid (see
        # the cluster-scope contract). fsid-keying applies only to reachable
        # clusters whose status succeeded.
        if pve_conf:
            error["message"] = "{}: {}".format(
                PVE_CONF_HINT.format(pve_conf), error.get("message")
            )[:ERROR_MESSAGE_MAX]
        result["collection"]["error"] = error
        return result

    result["collection"]["reachable"] = True
    result["collection"]["status_ok"] = True
    _apply_status(result, status)

    if not _past_deadline(deadline, name):
        df, error = _run_ceph_cached(base, ["df"], name)
        if error:
            log(
                "ceph df failed for cluster {}: {}".format(name, error.get("message")),
                "error",
            )
        else:
            result["collection"]["df_ok"] = True
            result["capacity"] = _parse_capacity(df)
            result["pools"], result["pools_truncated"] = _parse_pools(df)

    if not _past_deadline(deadline, name):
        tree, error = _run_ceph_cached(base, ["osd", "tree"], name)
        if error:
            log(
                "ceph osd tree failed for cluster {}: {}".format(
                    name, error.get("message")
                ),
                "error",
            )
        else:
            result["collection"]["tree_ok"] = True
            result["hosts"] = _parse_host_osd_counts(tree)

    if not _past_deadline(deadline, name):
        perf, error = _run_ceph_cached(base, ["osd", "perf"], name)
        if error:
            log(
                "ceph osd perf failed for cluster {}: {}".format(
                    name, error.get("message")
                ),
                "error",
            )
        else:
            result["collection"]["perf_ok"] = True
            result["osd_perf"], result["osd_perf_truncated"] = _parse_osd_perf(perf)

    if not _past_deadline(deadline, name):
        osd_df, error = _run_ceph_cached(base, ["osd", "df"], name)
        if error:
            log(
                "ceph osd df failed for cluster {}: {}".format(
                    name, error.get("message")
                ),
                "error",
            )
        else:
            result["collection"]["osd_df_ok"] = True
            result["osd_df"], result["osd_df_truncated"] = _parse_osd_df(osd_df)

    return result


def _past_deadline(deadline, name):
    """True once this cluster's enrichment budget is spent (logged once per hit).

    Checked before each enrichment command; the commands already run core-first
    (df -> tree -> perf -> osd df) so what gets shed is always the least-critical
    tail. The shed commands keep their *_ok False, which the server treats as
    "section not collected" -- identical to a per-command failure.
    """
    if time.monotonic() < deadline:
        return False
    log(
        "ceph: enrichment deadline reached for cluster {}, "
        "skipping remaining commands".format(name),
        "error",
    )
    return True


def _empty_result(name):
    # Every value here is the "not collected" default. A reachable cluster
    # overwrites the sections whose command succeeded; the *_truncated flags stay
    # False until a real cap hit sets them (an omitted section is never
    # "truncated"). An unreachable cluster returns this dict verbatim (fsid None,
    # all metrics None) -- the new v2 keys are additive nulls the server
    # presence-guards, so the unreachable payload stays semantically "as-is".
    return {
        "fsid": None,
        "configured_name": name,
        "collection": {
            "reachable": False,
            "status_ok": False,
            "df_ok": False,
            "tree_ok": False,
            "perf_ok": False,
            "osd_df_ok": False,
            "error": None,
        },
        "health": None,
        "mon": None,
        "osd": None,
        "pg": None,
        "io": None,
        "recovery": None,
        "osd_fullness": None,
        "capacity": None,
        "pools": None,
        "pools_truncated": False,
        "osd_perf": None,
        "osd_perf_truncated": False,
        "osd_df": None,
        "osd_df_truncated": False,
        "hosts": None,
    }


def _pve_conf(cluster):
    """The installer's copy of a Proxmox VE node's ceph.conf, when ceph needs it.

    Only for the default cluster ("ceph", the one name pveceph creates) with no
    conf path from the server, no CEPH_CONF in the environment, a default config
    this account cannot read (on a PVE node, the link to /etc/pve/ceph.conf)
    and a copy in the config directory. Anywhere else ceph keeps its own search
    path, as before. Checked every tick: an update that writes or removes the
    copy, or a change of the default config's permissions, takes effect on the
    next one (and changes the cache key, which holds the -c argument).
    """
    if cluster.get("conf") or (cluster.get("name") or "ceph") != "ceph":
        return None
    if os.environ.get("CEPH_CONF"):
        return None
    # The copy first: it is in the agent's own directory, and only a node
    # that has one is asked about the default config, which may be on pmxcfs.
    path = os.path.join(config_dir(), PVE_CONF_NAME)
    if not os.path.isfile(path):
        return None
    if _default_conf_readable():
        return None
    return path


def _default_conf_readable():
    """os.access(DEFAULT_CONF, R_OK), bounded: False while pmxcfs does not answer."""
    global _stalled_access
    if _stalled_access is not None:
        if _stalled_access.is_alive():
            return False
        _stalled_access = None
    try:
        return call_bounded(
            lambda: os.access(DEFAULT_CONF, os.R_OK),
            DEFAULT_CONF_CHECK_TIMEOUT,
            name="ceph-default-conf",
        )
    except WorkerTimeout as stalled:
        _stalled_access = stalled.worker
        log(
            "ceph: {} did not answer in {}s (pmxcfs); using {}".format(
                DEFAULT_CONF, DEFAULT_CONF_CHECK_TIMEOUT, PVE_CONF_NAME
            ),
            "error",
        )
        return False


def _base_args(cluster, pve_conf=None):
    """Build the shared CLI args for auth/connection for one cluster.

    Trust model: cluster config (name/conf/keyring/id) comes from the fivenines
    backend, the same trusted control plane that supplies snmp communities and
    redis/postgres credentials. Values go into an argv LIST (no shell), so there
    is no shell injection, and we do not allowlist paths (inconsistent with
    every other collector's trust of backend config). Each value is coerced to
    str so a mis-typed (non-string, even non-hashable) config field cannot crash
    the subprocess call or the cache key -- it degrades to a clean CLI error
    contained by the per-cluster guard in ceph_metrics.

    pve_conf (_pve_conf) is the config path used when the server sends none.
    """
    args = ["--connect-timeout", str(CONNECT_TIMEOUT)]
    name = cluster.get("name") or "ceph"
    if name != "ceph":
        args += ["--cluster", str(name)]
    conf = cluster.get("conf")
    if not conf and pve_conf:
        # ceph names the cluster after a -c file it is not told otherwise:
        # through pve_ceph.conf it would be "pve_ceph", and the key looked
        # for at /etc/ceph/pve_ceph.client.<id>.keyring instead of the
        # ceph.client.<id>.keyring the README has the operator create.
        args += ["--cluster", "ceph"]
        conf = pve_conf
    if conf:
        args += ["-c", str(conf)]
    cid = cluster.get("id") or "fivenines"
    args += ["--name", "client.{}".format(cid)]
    keyring = cluster.get("keyring")
    if keyring:
        args += ["--keyring", str(keyring)]
    # use_sudo is reserved by the contract for a future restricted-wrapper
    # fallback; v1 is keyring-only. Surface intent rather than silently ignore.
    if cluster.get("use_sudo"):
        log(
            "ceph use_sudo is not supported yet; using keyring auth for {}".format(
                name
            ),
            "info",
        )
    return args


def _run_ceph_cached(base, cmd, name):
    # Cache successes only (store_if): caching an error would keep reporting a
    # stale failure for the whole TTL after the cluster recovers. A persistently
    # down cluster is re-tried every tick, which is what we want -- the
    # subprocess timeout bounds the cost.
    #
    # Key on the connection identity (base carries conf/keyring/id/--cluster),
    # NOT just name: two clusters that share a name -- or both omit it and
    # default to "ceph" -- but point at different clusters must not collide and
    # serve each other's cached status/fsid. base also changes when the backend
    # re-points a cluster's conf/keyring/id, so a config change invalidates the
    # entry instead of serving stale data for the TTL.
    key = (tuple(base), tuple(cmd))
    return _cache.get_or_compute(
        key,
        CACHE_TTL,
        lambda: _run_ceph(base, cmd, name),
        store_if=lambda result: result[1] is None,
    )


def _run_ceph(base, cmd, name):
    """Run one `ceph ... -f json` subcommand.

    Returns (parsed_json, None) on success or (None, error_dict) on failure.
    Never raises -- a failure becomes an error dict the caller records.
    """
    full = ["ceph"] + base + cmd + ["-f", "json"]
    try:
        proc = subprocess.run(
            full,
            capture_output=True,
            text=True,
            timeout=SUBPROCESS_TIMEOUT,
            env=get_clean_env(),
        )
    except subprocess.TimeoutExpired:
        log("ceph {} timed out for cluster {}".format(" ".join(cmd), name), "error")
        return None, {
            "type": "timeout",
            "message": "timed out after {}s".format(SUBPROCESS_TIMEOUT),
        }
    except Exception as e:
        return None, {"type": "unknown", "message": str(e)}

    if proc.returncode != 0:
        stderr = (proc.stderr or "").strip()
        # Redact before the message rides the payload to the server: the
        # config-supplied conf/keyring paths mean ceph may quote lines of
        # whatever file it was pointed at into its parse errors (and legit
        # ceph stderr can embed credentials from a broken conf). Classify on
        # the RAW stderr so redaction can never change the error type. The
        # redact input is prefix-bounded: only 500 chars ship, and running
        # the redaction regexes over an arbitrarily large stderr (ceph can
        # dump whole blobs) is avoidable CPU on the collection loop.
        # The hint _poll_cluster puts before the error of a cluster read through
        # the installer's copy takes its room from the message.
        room, copy = ERROR_MESSAGE_MAX, os.path.join(config_dir(), PVE_CONF_NAME)
        if copy in base:
            room = max(0, room - len(PVE_CONF_HINT.format(copy) + ": "))
        return None, {
            "type": _classify_error(stderr),
            "message": redact_excerpt(stderr[:2000], room),
        }

    try:
        parsed = json.loads(proc.stdout)
    except (ValueError, TypeError) as e:
        return None, {"type": "parse_error", "message": str(e)}
    # json.loads accepts any valid JSON; a returncode-0 command that emits
    # null / a list / a scalar would otherwise pass as "success" and crash the
    # parsers' top-level .get(). Treat non-object output as a parse error so a
    # responding-but-odd command degrades cleanly instead of blanking the
    # cluster as an "unknown" error.
    if not isinstance(parsed, dict):
        return None, {
            "type": "parse_error",
            "message": "expected JSON object, got {}".format(type(parsed).__name__),
        }
    return parsed, None


def _classify_error(stderr):
    low = stderr.lower()
    # Connectivity first: a mon-hunting "authenticate timed out" is an outage,
    # not a keyring problem, and must not be swallowed by an "auth" match.
    if (
        "connect" in low
        or "unreachable" in low
        or "no mon" in low
        or "timed out" in low
        or "timeout" in low
    ):
        return "unreachable"
    if (
        "permission" in low
        or "access denied" in low
        or "eacces" in low
        or "errno 13" in low
        or "authentication error" in low
    ):
        return "auth_error"
    return "ceph_error"


def _apply_status(result, status):
    result["fsid"] = status.get("fsid")
    result["health"] = _parse_health(status)
    result["mon"] = _parse_mon(status)
    result["osd"] = _parse_osd(status)
    result["pg"] = _parse_pg(status)
    # io/recovery/osd_fullness ride the status call that already succeeded, so
    # they are set unconditionally here (no separate *_ok flag): if status_ok is
    # True the server can trust all three objects exist.
    result["io"] = _parse_io(status)
    result["recovery"] = _parse_recovery(status)
    result["osd_fullness"] = _parse_osd_fullness(status)


def _parse_health(status):
    """Health is {status, checks} on Luminous+ and a plain string before it."""
    health = status.get("health")
    if isinstance(health, dict):
        checks = health.get("checks")
        names = list(checks.keys()) if isinstance(checks, dict) else []
        return {"status": health.get("status"), "checks": names}
    if isinstance(health, str):
        return {"status": health, "checks": []}
    overall = status.get("overall_status")
    if isinstance(overall, str):
        return {"status": overall, "checks": []}
    return {"status": "UNKNOWN", "checks": []}


def _parse_mon(status):
    quorum = status.get("quorum")
    monmap = status.get("monmap")
    if not isinstance(monmap, dict):
        monmap = {}
    mons = monmap.get("mons")
    total = len(mons) if isinstance(mons, list) else monmap.get("num_mons")
    in_quorum = len(quorum) if isinstance(quorum, list) else None
    return {"in_quorum": in_quorum, "total": total}


def _parse_osd(status):
    osdmap = status.get("osdmap")
    if not isinstance(osdmap, dict):
        osdmap = {}
    # Older releases double-nest under osdmap.osdmap; newer flatten it.
    nested = osdmap.get("osdmap")
    inner = nested if isinstance(nested, dict) else osdmap
    return {
        "up": inner.get("num_up_osds"),
        "in": inner.get("num_in_osds"),
        "total": inner.get("num_osds"),
    }


def _parse_pg(status):
    """Bucket PGs by substring over state_name. Compound states (e.g.
    active+undersized+degraded) count in every matching bucket -- overlap is
    expected. inactive == any PG whose state does not contain "active".
    """
    pgmap = status.get("pgmap")
    if not isinstance(pgmap, dict):
        pgmap = {}
    by_state = pgmap.get("pgs_by_state")
    degraded = inactive = undersized = 0
    if isinstance(by_state, list):
        for entry in by_state:
            if not isinstance(entry, dict):
                continue
            state_name = entry.get("state_name")
            name = state_name.lower() if isinstance(state_name, str) else ""
            count = entry.get("count")
            # bool is an int subclass; reject it so a JSON boolean count
            # is not silently added as 0/1.
            if not isinstance(count, int) or isinstance(count, bool):
                count = 0
            if "degraded" in name:
                degraded += count
            if "undersized" in name:
                undersized += count
            if "active" not in name:
                inactive += count
    return {
        "total": pgmap.get("num_pgs"),
        "degraded": degraded,
        "inactive": inactive,
        "undersized": undersized,
    }


def _num_or_zero(value):
    """Numeric passthrough with absent/malformed -> 0.

    pgmap io/recovery keys are omitted by the mgr when a cluster is idle -- that
    is a true zero, not missing data, so a missing (None) or non-numeric value
    normalizes to 0. bool is an int subclass; reject it so a stray JSON boolean
    is not forwarded as 0/1.
    """
    if isinstance(value, bool):
        return 0
    if isinstance(value, (int, float)):
        return value
    return 0


def _parse_io(status):
    """Client I/O throughput/IOPS from pgmap (absent keys -> 0).

    Emitted whenever status succeeded (the caller only reaches this after
    status_ok), so an idle cluster reports an all-zeros object rather than a
    null -- the server can graph a flat line instead of a gap.
    """
    pgmap = status.get("pgmap")
    if not isinstance(pgmap, dict):
        pgmap = {}
    return {
        "read_bytes_sec": _num_or_zero(pgmap.get("read_bytes_sec")),
        "write_bytes_sec": _num_or_zero(pgmap.get("write_bytes_sec")),
        "read_op_per_sec": _num_or_zero(pgmap.get("read_op_per_sec")),
        "write_op_per_sec": _num_or_zero(pgmap.get("write_op_per_sec")),
    }


def _parse_recovery(status):
    """Recovery/rebalance progress from pgmap (absent keys -> 0, same as io)."""
    pgmap = status.get("pgmap")
    if not isinstance(pgmap, dict):
        pgmap = {}
    return {
        "recovering_objects_per_sec": _num_or_zero(
            pgmap.get("recovering_objects_per_sec")
        ),
        "recovering_bytes_per_sec": _num_or_zero(
            pgmap.get("recovering_bytes_per_sec")
        ),
        "misplaced_objects": _num_or_zero(pgmap.get("misplaced_objects")),
        "misplaced_total": _num_or_zero(pgmap.get("misplaced_total")),
        "degraded_objects": _num_or_zero(pgmap.get("degraded_objects")),
        "degraded_total": _num_or_zero(pgmap.get("degraded_total")),
    }


def _parse_osd_fullness(status):
    """nearfull/full OSD counts from the OSD_NEARFULL / OSD_FULL health checks.

    Ceph raises a health check IFF the condition is active, so in a valid checks
    dict an ABSENT check is the mon positively asserting a true zero -- the same
    absent-means-0 rule this collector applies to idle pgmap io/recovery keys. A
    healthy cluster therefore reports 0 (a flat line the server can chart and an
    alert can resolve against), not a null that would make "healthy" and "no
    data" indistinguishable.

    None is reserved for genuine unknowns: a PRESENT-but-unparseable check (see
    _extract_fullness_count), or a malformed health/checks structure where we
    cannot even tell which checks are active -- there, both counts are None.
    """
    health = status.get("health")
    checks = health.get("checks") if isinstance(health, dict) else None
    if not isinstance(checks, dict):
        return {"nearfull": None, "full": None}
    return {
        "nearfull": (
            _extract_fullness_count(checks["OSD_NEARFULL"])
            if "OSD_NEARFULL" in checks
            else 0
        ),
        "full": (
            _extract_fullness_count(checks["OSD_FULL"])
            if "OSD_FULL" in checks
            else 0
        ),
    }


def _extract_fullness_count(check):
    """Pull an OSD count out of one PRESENT health check, else None.

    Prefer summary.count (added in later releases); fall back to the leading
    integer of summary.message ("3 nearfull osd(s)") for older mons that only
    carry the human string. A present check we cannot turn into an integer -- a
    non-dict check, a non-dict summary, an unparseable message -- is None
    ("unknown"), NEVER a fabricated 0: the check fired, so a wrong 0 would
    silence a real nearfull/full condition. (Absent checks are handled as a true
    0 by the caller; this helper only ever sees present ones.)
    """
    if not isinstance(check, dict):
        return None
    summary = check.get("summary")
    if not isinstance(summary, dict):
        return None
    count = summary.get("count")
    if isinstance(count, int) and not isinstance(count, bool):
        return count
    message = summary.get("message")
    if isinstance(message, str):
        return _leading_int(message)
    return None


def _leading_int(message):
    match = _LEADING_INT.match(message)
    return int(match.group(1)) if match else None


def _parse_capacity(df):
    stats = df.get("stats")
    if not isinstance(stats, dict):
        stats = {}
    used = stats.get("total_used_bytes")
    if used is None:
        used = stats.get("total_used_raw_bytes")
    return {
        "total_bytes": stats.get("total_bytes"),
        "used_bytes": used,
        "avail_bytes": stats.get("total_avail_bytes"),
    }


def _parse_pools(df):
    """Per-pool usage from `ceph df`. Returns (pools, truncated).

    percent_used is forwarded verbatim as the 0-1 float ceph reports (the server
    converts for display). Capped at POOLS_CAP: the flag is set from the raw
    input length so it is honest even if some entries are skipped as non-dicts.
    """
    pools = df.get("pools")
    if not isinstance(pools, list):
        return [], False
    truncated = len(pools) > POOLS_CAP
    result = []
    for pool in pools[:POOLS_CAP]:
        if not isinstance(pool, dict):
            continue
        stats = pool.get("stats")
        if not isinstance(stats, dict):
            stats = {}
        result.append(
            {
                "name": pool.get("name"),
                "id": pool.get("id"),
                "stored_bytes": stats.get("stored"),
                "objects": stats.get("objects"),
                "percent_used": stats.get("percent_used"),
                "max_avail_bytes": stats.get("max_avail"),
            }
        )
    return result, truncated


def _parse_host_osd_counts(tree):
    """Best-effort per-host OSD count from the CRUSH tree.

    Counts the children of each type=="host" bucket. Custom topologies without
    host buckets yield a partial/empty list -- never a hard source of truth.
    """
    nodes = tree.get("nodes")
    if not isinstance(nodes, list):
        return []
    hosts = []
    for node in nodes:
        if not isinstance(node, dict):
            continue
        if node.get("type") == "host":
            children = node.get("children")
            count = len(children) if isinstance(children, list) else 0
            hosts.append({"host": node.get("name"), "osd_count": count})
    return hosts


def _kb_to_bytes(value):
    """ceph reports OSD sizes in KiB; the contract is bytes-native. x1024, or
    None when the field is absent/non-numeric (bool rejected as an int subclass).
    """
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return value * 1024
    return None


def _osd_perf_infos(perf):
    """The per-OSD perf list, tolerant of both JSON shapes.

    Nautilus+ nests it under osdstats.osd_perf_infos; older releases put
    osd_perf_infos at the top level. Return [] when neither is present so the
    caller ships an empty (not null) array on a responding-but-empty cluster.
    """
    osdstats = perf.get("osdstats")
    if isinstance(osdstats, dict):
        infos = osdstats.get("osd_perf_infos")
        if isinstance(infos, list):
            return infos
    infos = perf.get("osd_perf_infos")
    if isinstance(infos, list):
        return infos
    return []


def _parse_osd_perf(perf):
    """Per-OSD commit/apply latency. Returns (osd_perf, truncated).

    Capped at OSD_CAP; the flag is set from the raw list length so the server
    can skip per-OSD emission on a clipped tick rather than ingest partial data.
    """
    infos = _osd_perf_infos(perf)
    truncated = len(infos) > OSD_CAP
    result = []
    for info in infos[:OSD_CAP]:
        if not isinstance(info, dict):
            continue
        stats = info.get("perf_stats")
        if not isinstance(stats, dict):
            stats = {}
        result.append(
            {
                "id": info.get("id"),
                "commit_latency_ms": stats.get("commit_latency_ms"),
                "apply_latency_ms": stats.get("apply_latency_ms"),
            }
        )
    return result, truncated


def _parse_osd_df(osd_df):
    """Per-OSD fullness (bytes + utilization). Returns (osd_df, truncated).

    kb_* fields are converted to bytes (x1024) to stay bytes-native like
    capacity; utilization is forwarded verbatim as the 0-100 float. Capped at
    OSD_CAP with the same honest-flag semantics as _parse_osd_perf.

    Plain `ceph osd df` emits only OSD rows, but a node whose type is present and
    not "osd" is skipped defensively: if the command is ever pointed at `osd df
    tree`, the host/root CRUSH buckets it interleaves would otherwise ingest as
    phantom OSDs. A node with no type (the plain-command shape) is kept.
    """
    nodes = osd_df.get("nodes")
    if not isinstance(nodes, list):
        return [], False
    truncated = len(nodes) > OSD_CAP
    result = []
    for node in nodes[:OSD_CAP]:
        if not isinstance(node, dict):
            continue
        node_type = node.get("type")
        if node_type is not None and node_type != "osd":
            continue
        result.append(
            {
                "id": node.get("id"),
                "name": node.get("name"),
                "utilization": node.get("utilization"),
                "total_bytes": _kb_to_bytes(node.get("kb")),
                "used_bytes": _kb_to_bytes(node.get("kb_used")),
                "avail_bytes": _kb_to_bytes(node.get("kb_avail")),
                "status": node.get("status"),
            }
        )
    return result, truncated
