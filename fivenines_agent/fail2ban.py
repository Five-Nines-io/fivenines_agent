"""Fail2ban metrics collector for fivenines agent.

fail2ban-client runs in the UTF-8 locale (run_privileged's default env,
subprocess_utils.UTF8_PROGRAMS, #212): on Python 3.6 (Ubuntu 18.04, EL8) it
exits 255 under C as soon as a jail name or log path is not ASCII. Its output
is read as UTF-8, whatever the agent's own locale, a byte that is not UTF-8
replaced rather than failing the read. A jail name is the exception: it is
read with surrogateescape and passed back to `status <jail>` as the exact
bytes fail2ban printed (encoded by the agent, never by the filesystem
encoding of its locale), so a name with a byte that is not UTF-8, or one the
agent's locale cannot encode, still reads its jail; the payload ships it with
that byte replaced.
"""

import subprocess
import time
import re
from fivenines_agent.debug import debug, log
from fivenines_agent.subprocess_utils import run_privileged

_fail2ban_cache = {
    "timestamp": 0,
    "data": {}
}

CACHE_TTL = 60  # seconds


# fail2ban version, cached for the process lifetime once read successfully:
# it only changes on a package upgrade, and every fetch is a sudo spawn of a
# full Python CLI (~150-400ms).
_version_cache = None


def get_fail2ban_version() -> str:
    """Get fail2ban version string (cached per process)."""
    global _version_cache
    if _version_cache is not None:
        return _version_cache
    try:
        result = run_privileged(
            ["sudo", "-n", "fail2ban-client", "version"],
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            timeout=5,
        )
        if result.returncode == 0:
            # Output is like "Fail2Ban v0.11.2" (or just "0.11.2"). Require at
            # least one dot: the old r'v?([\d.]+)' matched the lone "2" inside
            # the word "Fail2Ban" first and reported version "2" -- worth
            # fixing now that the value is cached for the process lifetime.
            version = result.stdout.strip()
            match = re.search(r'v?(\d+(?:\.\d+)+)', version)
            if match:
                _version_cache = match.group(1)
            else:
                _version_cache = version
            return _version_cache
    except Exception as e:
        log(f"Error getting fail2ban version: {e}", 'debug')
    # Not cached: a transient failure retries on the next fetch.
    return "unknown"


def get_jail_list():
    """Get the list of active jails.

    Returns a list ([] when fail2ban runs with zero jails) or None when
    fail2ban-client itself is unusable (not installed, no sudo, daemon down).
    The None/[] split lets the caller keep the payload contract ({} =
    unavailable vs {"jails": []} = zero jails) WITHOUT a separate
    fail2ban_available() probe -- that probe ran the exact same
    `fail2ban-client status` command, doubling the sudo + CLI startup cost of
    every tick for no information this call does not already return.
    """
    try:
        result = run_privileged(
            ["sudo", "-n", "fail2ban-client", "status"],
            capture_output=True,
            encoding="utf-8",
            # The names go back to fail2ban as the bytes it printed.
            errors="surrogateescape",
            timeout=10,
        )
        if result.returncode != 0:
            # Only the names keep their bytes: the line gets them replaced.
            stderr = result.stderr.encode("utf-8", "surrogateescape").decode(
                "utf-8", "replace"
            )
            log(f"fail2ban-client status failed: {stderr}", 'error')
            return None

        # Parse output like:
        # Status
        # |- Number of jail:      2
        # `- Jail list:   sshd, apache-auth
        for line in result.stdout.split('\n'):
            if 'Jail list:' in line:
                jails_str = line.split(':', 1)[1].strip()
                if jails_str:
                    return [j.strip() for j in jails_str.split(',')]
        return []
    except Exception as e:
        log(f"Error getting jail list: {e}", 'error')
        return None


# The counter lines of `fail2ban-client status <jail>`, and their keys.
_COUNTER_LABELS = (
    ("Currently failed:", "currently_failed"),
    ("Total failed:", "total_failed"),
    ("Currently banned:", "currently_banned"),
    ("Total banned:", "total_banned"),
)

_COUNTER_RE = re.compile(r"[0-9]{1,18}")


def _counter(text):
    """A counter's value, or None when it is not a whole number.

    Plain digits only: int() would also take "+3", "-3" or "1_000", which
    fail2ban never prints for a count. At most 18 of them: int() raises past
    4300 digits, which would cost the whole jail, and no count is that long.
    """
    text = text.strip()
    return int(text) if _COUNTER_RE.fullmatch(text) else None


def _jail_name_sent(jail_name):
    """A jail's name as the payload carries it: a name from get_jail_list,
    each byte that is not UTF-8 replaced."""
    return jail_name.encode("utf-8", "surrogateescape").decode("utf-8", "replace")


def _unread_jail(name):
    """A jail none of whose figures is known: None, never 0 nor [], which
    read as "nothing banned / nothing failed" (#235)."""
    jail_info: dict = {"name": name}
    jail_info.update((key, None) for _, key in _COUNTER_LABELS)
    jail_info["banned_ips"] = None
    return jail_info


def get_jail_status(jail_name: str):
    """Get detailed status for a specific jail (a name from get_jail_list,
    which may carry surrogateescape'd bytes)."""
    raw_name = jail_name.encode("utf-8", "surrogateescape")
    name = _jail_name_sent(jail_name)
    try:
        result = run_privileged(
            ["sudo", "-n", "fail2ban-client", "status", raw_name],
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
        )
        if result.returncode != 0:
            log(f"fail2ban-client status {name} failed: {result.stderr}", 'error')
            return None

        # A counter or the IP list fail2ban-client did not print, or printed
        # as something other than a whole number, stays unknown (#235).
        jail_info = _unread_jail(name)

        # Parse output like:
        # Status for the jail: sshd
        # |- Filter
        # |  |- Currently failed: 3
        # |  |- Total failed:     147
        # |  `- File list:        /var/log/auth.log
        # `- Actions
        #    |- Currently banned: 2
        #    |- Total banned:     45
        #    `- Banned IP list:   1.2.3.4 5.6.7.8
        for line in result.stdout.split('\n'):
            line = line.strip()
            for label, key in _COUNTER_LABELS:
                if label in line:
                    jail_info[key] = _counter(line.split(label, 1)[1])
                    break
            else:
                if 'Banned IP list:' in line:
                    ips_str = line.split(':', 1)[1].strip()
                    jail_info["banned_ips"] = ips_str.split() if ips_str else []

        return jail_info
    except Exception as e:
        log(f"Error getting jail status for {name}: {e}", 'error')
        return None


@debug('fail2ban_metrics')
def fail2ban_metrics():
    """
    Collect fail2ban jail status and ban statistics.
    Cached for 60 seconds to avoid excessive subprocess calls.
    """
    global _fail2ban_cache
    now = time.time()

    # Return cached data if still valid
    if now - _fail2ban_cache["timestamp"] < CACHE_TTL:
        return _fail2ban_cache["data"]

    jails = get_jail_list()
    if jails is None:
        log("fail2ban unavailable (not installed or no sudo permissions)", 'debug')
        data = {}
    elif not jails:
        log("No fail2ban jails found", 'debug')
        data = {
            "version": get_fail2ban_version(),
            "jails": []
        }
    else:
        jail_data = []
        for jail in jails:
            # A jail that could not be read is still one fail2ban lists: left
            # out, it would read as removed from its configuration (#438).
            status = get_jail_status(jail) or _unread_jail(_jail_name_sent(jail))
            jail_data.append(status)

        data = {
            "version": get_fail2ban_version(),
            "jails": jail_data
        }

    _fail2ban_cache["timestamp"] = now
    _fail2ban_cache["data"] = data
    return data
