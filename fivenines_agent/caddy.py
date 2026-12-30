import json

from fivenines_agent.debug import debug, log
from fivenines_agent.http_body import get_capped_body
from fivenines_agent.scrub import log_safe

# Caddy Admin API metrics collector
# Caddy exposes an admin API (default: localhost:2019) that provides:
# - Server configuration
# - Reverse proxy upstream health
# - Runtime metrics
#
# The admin API must be enabled in Caddy config (enabled by default).
# See: https://caddyserver.com/docs/api
#
# Unknown is null, never 0 (#234): a side read that fails (a non-200, a
# transport error, a body of another shape) ships its keys as null, in one
# shape whatever the failure, so a network blip never reads as "no unhealthy
# upstreams".

# Keys of the /reverse_proxy/upstreams read, all null when it failed.
_UPSTREAM_KEYS = (
    "upstreams",
    "upstreams_total",
    "upstreams_healthy",
    "upstreams_unhealthy",
)

# Keys of the /pki/ca/local read, all null when it failed.
_PKI_KEYS = ("pki_enabled", "pki_root_cn", "pki_intermediate_cn")

# /config/ is the whole configuration: large with thousands of sites.
_MAX_BODY_BYTES = 8 * 1024 * 1024


class _Unknown(Exception):
    """A part of the Caddy config whose shape the agent does not know."""


def _get_json(url):
    """GET *url* and return its decoded JSON body; raise on a non-200."""
    response, body = get_capped_body(url, _MAX_BODY_BYTES, 5)
    if body is None:
        raise ValueError(f"status {response.status_code}")
    return json.loads(body)


def _count(value):
    """An upstream counter as Caddy sends it, an integer; anything else
    (absent, a float such as 1e999, which would serialize as Infinity and
    make the whole payload unreadable) is unknown."""
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    return None


def _upstreams(admin_api_url):
    """The upstream keys from /reverse_proxy/upstreams.

    Caddy sends a list of {address, num_requests, fails}; before 2.5.2 each
    row also carried `healthy` (removed upstream in 9864b13: health is decided
    per reverse_proxy handler, and the pool-wide endpoint cannot know it). A
    row without a boolean `healthy` ships `healthy: null`, and the
    healthy/unhealthy rollups are numbers only when every row carries one --
    reading a missing flag as healthy reported every upstream of a current
    Caddy as up.
    """
    try:
        rows = _get_json(f"{admin_api_url}/reverse_proxy/upstreams")
        if not isinstance(rows, list) or not all(isinstance(r, dict) for r in rows):
            raise ValueError("not a list of upstream objects")
    except Exception as e:
        log(f"Could not fetch Caddy upstreams: {log_safe(e)}", "debug")
        return dict.fromkeys(_UPSTREAM_KEYS)

    upstreams = []
    for row in rows:
        address = row.get("address")
        healthy = row.get("healthy")
        upstreams.append(
            {
                "address": address if isinstance(address, str) else None,
                "num_requests": _count(row.get("num_requests")),
                "fails": _count(row.get("fails")),
                "healthy": healthy if isinstance(healthy, bool) else None,
            }
        )

    flags = [u["healthy"] for u in upstreams]
    known = all(flag is not None for flag in flags)
    return {
        "upstreams": upstreams,
        "upstreams_total": len(upstreams),
        "upstreams_healthy": sum(flags) if known else None,
        "upstreams_unhealthy": flags.count(False) if known else None,
    }


def _pki(admin_api_url):
    """The PKI keys from /pki/ca/local.

    Caddy answers the default CA's id even when no PKI app is configured (it
    provisions it), so anything but a 200 carrying that CA (an object whose
    `id` is "local") is a failed read, not "PKI disabled". A name that is not
    a string is unknown.
    """
    try:
        info = _get_json(f"{admin_api_url}/pki/ca/local")
        if not isinstance(info, dict) or info.get("id") != "local":
            raise ValueError("not the local CA")
    except Exception as e:
        log(f"Could not fetch Caddy PKI: {log_safe(e)}", "debug")
        return dict.fromkeys(_PKI_KEYS)
    root = info.get("root_common_name")
    intermediate = info.get("intermediate_common_name")
    return {
        "pki_enabled": True,
        "pki_root_cn": root if isinstance(root, str) else None,
        "pki_intermediate_cn": intermediate if isinstance(intermediate, str) else None,
    }


def _member(parent, key):
    """parent[key] as an object: a missing or null member is an empty one
    (Caddy writes null for an unconfigured app), anything else is _Unknown."""
    value = parent.get(key)
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise _Unknown(key)
    return value


def _app_counts(config):
    """The app keys counted from the /config/ document.

    A null config (Caddy runs with none loaded) has no apps. Each count is
    null when a part it is counted from has a shape the agent does not know,
    the others still counted.
    """
    if config is None:
        config = {}
    counts: dict = {}
    try:
        apps = _member(config, "apps")
    except _Unknown:
        return dict.fromkeys(
            ("apps_configured", "http_servers_count", "tls_automation_policies")
        )
    counts["apps_configured"] = list(apps.keys())

    try:
        servers = _member(_member(apps, "http"), "servers")
        counts["http_servers_count"] = len(servers)
    except _Unknown:
        counts["http_servers_count"] = None

    try:
        policies = _member(_member(apps, "tls"), "automation").get("policies")
        if policies is None:
            policies = []
        if not isinstance(policies, list):
            raise _Unknown("policies")
        counts["tls_automation_policies"] = len(policies)
    except _Unknown:
        counts["tls_automation_policies"] = None
    return counts


@debug("caddy_metrics")
def caddy_metrics(admin_api_url="http://localhost:2019"):
    """
    Collect metrics from Caddy's admin API.

    Args:
        admin_api_url: URL of Caddy's admin API (default: http://localhost:2019)

    Returns:
        dict: Metrics dictionary, or None when /config/ cannot be read (the
        admin API is down, or answers something that is not Caddy's JSON)
    """
    import requests

    try:
        # /config/ decides reachability: Caddy always answers it with a JSON
        # object, or null when no config is loaded, so an empty or non-JSON
        # body, or JSON of another shape, is not a Caddy admin API.
        config_response, body = get_capped_body(
            f"{admin_api_url}/config/", _MAX_BODY_BYTES, 5
        )
        if body is None:
            log(
                f"Caddy admin API returned status {config_response.status_code}",
                "debug",
            )
            return None
        config = json.loads(body)
        if config is not None and not isinstance(config, dict):
            log("Caddy admin API answered /config/ with no config object", "debug")
            return None

        metrics = {"config_loaded": config is not None}
        metrics.update(_upstreams(admin_api_url))
        metrics.update(_pki(admin_api_url))
        metrics.update(_app_counts(config))
        return metrics

    except requests.exceptions.ConnectionError:
        log("Cannot connect to Caddy admin API", "debug")
        return None
    except Exception as e:
        log(f"Error collecting Caddy metrics: {log_safe(e)}", "error")
        return None
