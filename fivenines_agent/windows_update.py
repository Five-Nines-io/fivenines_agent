"""Windows Update state, the reader tier (WIN.1, fivenines_server#3247, epic
#3245).

What Windows says about its updates, read as the agent's own unprivileged
account: the OS build, the update source and its policies, Windows' own record
of its searches and the Operational log's searches and failures, the reboot
signals, and the installed KBs. The design is the server repo's
docs/designs/package-updates-windows.md ("Agent: the windows_update
collector", Probe Results W1-W14). What only an administrator reads (what
Windows Update offers, its history) is not here: the account cannot search
(W1, W2), the helper (WIN.3) does that.

SERVER-DRIVEN and off the collection loop: `WindowsUpdateWorker` is its own
daemon thread (the AptStateWorker skeleton), idle until /collect's config
carries the TOP-LEVEL `windows_update` key. Then it reads hourly and POSTs to
/apt_state, the package-state endpoint, every message naming its manager
(`manager: "windows_update"`, E26 of the neutral layer): the full payload, or
{hash, unchanged: true} when its hash equals the top-level `apt_state_hash`
the server returns; {status: "error", reason: "timeout"} when the read
outlived its bound; {status: "unavailable"} once a day where pywin32 is
missing (a source run, never the MSI's binary).

Each read is one pass on a `bounded.call_bounded` worker abandoned after
PASS_TIMEOUT (60 s), COM initialised multithreaded in that worker; inside it
Win32_QuickFixEngineering gets QFE_TIMEOUT (30 s) of its own, past which
`installed_kbs` is null and the rest ships. No pass (and no QFE read) starts
while an abandoned one still runs.

Never sent: a URL, a path, a credential, a computer name. The WSUS is its host
and port, plus the sha256 of the lowercased scheme://host:port; the pending
renames are a count. Ages, never timestamps: the hash covers the identities
the ages come from (Windows' last search and install dates, the keys'
LastWriteTime, the Operational log's RecordIds), never the ages.

The contract is tests/fixtures/windows_update_contract_payload.json.
"""

import importlib
import json
import os
import re
import sys
import time
from datetime import date, datetime, timezone

from fivenines_agent import apt_state, payload_json
from fivenines_agent import windows_update_common as common
from fivenines_agent.apt_state import UNAVAILABLE_INTERVAL, AptStateWorker
from fivenines_agent.bounded import WorkerTimeout, call_bounded
from fivenines_agent.debug import log
from fivenines_agent.env import config_dir
from fivenines_agent.scrub import log_safe, scrub_str
from fivenines_agent.windows_update_common import (
    _DEFAULT_PORTS,
    _GUID,
    _HOST,
    _IPV6,
    FILETIME_EPOCH,
    POLICY,
    POLICY_AU,
    _guid,
    _hresult,
    _int,
    wu_server,
)
from fivenines_agent.windows_update_events import (
    CURSOR_FILE,
    SYSTEM_LOG,
    UpdateHistory,
    acknowledged,
)


# Re-exported: these moved to windows_update_common for the helper, and
# WIN.1's tests still read them from this module.
__all__ = ["_DEFAULT_PORTS", "_GUID", "_HOST", "_IPV6"]

MANAGER = "windows_update"
# G3 (WIN.3): the server reads the helper's sections.
PENDING_KEY = "windows_update_pending"
# The pending section's hash, compared as apt's `upgrade` is.
PENDING_HASH_KEY = "apt_upgrade_hash"
# The server reads what Windows installed (windows_update_events).
EVENTS_KEY = "windows_update_events"

# What the reader imports (py2exe_windows.ps1's --check-imports names them).
PYWIN32_MODULES = (
    "winreg",
    "pythoncom",
    "win32com.client",
    "win32evtlog",
    "win32service",
)

# --- Bounds ---------------------------------------------------------------------

# The whole pass (W4-W10 measured each read well under a second on fresh
# images), and Win32_QuickFixEngineering inside it: its provider walks the
# servicing store, tens of seconds on a host with years of updates (E7).
PASS_TIMEOUT = 60
QFE_TIMEOUT = 30
# The capability probe: one registry open and one COM read.
PROBE_TIMEOUT = 10
# Before an entry of the log that did not render is asked for again.
RENDER_RETRY = 0.5

MAX_INSTALLED_KBS = 512
# Service ids in the Operational log: Windows Update, Microsoft Update, a WSUS,
# Defender's and the flighting service: a handful.
MAX_SERVICES = 16
# Records read from the Operational log, newest first. It is 1 MB by default
# (31-60 records on the runner images, W7), but an administrator can grow it.
MAX_RECORDS = 10000

FIELD_MAX = 256
SHORT_MAX = 64

# The body budget without the history (rpm's E30 number): far above what these
# sections reach (512 KBs at ~80 bytes), cut from the end of installed_kbs.
BODY_BUDGET = 6_000_000
# What the hashes add to the encoded body after fit_budget: the payload's
# member, `"hash": "<64 hex>", ` in front, and the pending section's, whose
# null placeholder becomes the 64 hex digits in quotes.
HASH_ROOM = len('"hash": "' + "0" * 64 + '", ')
PENDING_HASH_ROOM = len('"' + "0" * 64 + '"') - len("null")

DAY = 86400

# --- Where Windows keeps it -------------------------------------------------------

CURRENT_VERSION = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion"
UPDATE_POLICY = r"SOFTWARE\Microsoft\WindowsUpdate\UpdatePolicy\Settings"
WU_REBOOT_REQUIRED = (
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update"
    r"\RebootRequired"
)
CBS_REBOOT_PENDING = (
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing"
    r"\RebootPending"
)
SESSION_MANAGER = r"SYSTEM\CurrentControlSet\Control\Session Manager"
RENAME_VALUES = ("PendingFileRenameOperations", "PendingFileRenameOperations2")
ACTIVE_COMPUTER_NAME = (
    r"SYSTEM\CurrentControlSet\Control\ComputerName\ActiveComputerName"
)
COMPUTER_NAME = r"SYSTEM\CurrentControlSet\Control\ComputerName\ComputerName"
OPERATIONAL_LOG = "Microsoft-Windows-WindowsUpdateClient/Operational"

OS_VALUES = ("CurrentBuild", "UBR", "EditionID", "InstallationType", "DisplayVersion")

# Policy value -> payload field, each an integer (a DWORD) or null when unset.
POLICY_INTS = {
    "DisableWindowsUpdateAccess": "disable_windows_update_access",
    "DoNotConnectToWindowsUpdateInternetLocations": "do_not_connect_to_internet_locations",
    "DeferQualityUpdates": "defer_quality_updates",
    "DeferQualityUpdatesPeriodInDays": "defer_quality_updates_days",
    "DeferFeatureUpdates": "defer_feature_updates",
    "DeferFeatureUpdatesPeriodInDays": "defer_feature_updates_days",
    "TargetReleaseVersion": "target_release_version",
}
POLICY_AU_INTS = {
    "UseWUServer": "use_wu_server",
    "NoAutoUpdate": "no_auto_update",
    "AUOptions": "au_options",
}
UPDATE_POLICY_INTS = {
    "PausedQualityStatus": "paused_quality_status",
    "PausedFeatureStatus": "paused_feature_status",
}

# winsvc.h start types (windows_services' table; boot and system are drivers').
START_TYPES = {0: "boot", 1: "system", 2: "automatic", 3: "manual", 4: "disabled"}

# The Operational log's search events (W7): 26 "successfully found N updates",
# 25 "failed to check for updates with error 0x...". Their EventData names.
EVENT_FOUND = 26
EVENT_FAILED = 25
DATA_COUNT = "updateCount"
DATA_ERROR = "errorCode"
DATA_SERVICE = "serviceGuid"
# How far, in seconds, the automatic search's event 26 may stand from Windows'
# date of that search (recorded: from 5.2 s before it to 3.8 s after).
AUTOMATIC_WITHIN = 10

# Windows' "never" for AutoUpdate.Results dates (W6).
NEVER_YEAR = 1601

_QFE_US_DATE = re.compile(r"^(\d{1,2})/(\d{1,2})/(\d{4})$")
_QFE_FILETIME = re.compile(r"^[0-9A-Fa-f]{16}$")

# The worker of a pass, or of a QFE read, that outlived its bound, while it is
# still alive: no second one starts until it returns.
_stalled_pass = None
_stalled_qfe = None
_stalled_probe = None


def windows_update_requested(config):
    """True when the server asked for the Windows Update state (the
    top-level `windows_update` key; never nested, never splatted)."""
    return isinstance(config, dict) and bool(config.get(MANAGER))


def pending_requested(config):
    """True when the server also asked for the helper's sections (G3: the
    TOP-LEVEL `windows_update_pending` key, meaningful only beside
    `windows_update`; never nested, never splatted)."""
    return windows_update_requested(config) and bool(config.get(PENDING_KEY))


def events_requested(config):
    """True when the server also asked for what Windows installed (the
    TOP-LEVEL `windows_update_events` key, meaningful only beside
    `windows_update`; never nested, never splatted)."""
    return windows_update_requested(config) and bool(config.get(EVENTS_KEY))


def available():
    """True where the pywin32 modules the reader uses import (the MSI's
    binary bundles them); False elsewhere, and where one fails to load
    (a pywin32 DLL that does not initialise raises OSError, not
    ImportError): the capability probe calls this at the agent's start."""
    try:
        for module in PYWIN32_MODULES:
            importlib.import_module(module)
    except Exception:
        return False
    return True


# --- Small helpers ----------------------------------------------------------------


def _scrub(value, max_len=FIELD_MAX):
    if not isinstance(value, str):
        return None
    value = scrub_str(value.strip(), max_len)
    return value or None


def _age(then, now):
    """Whole seconds since `then`, never negative."""
    return max(0, int(now - then))


def _filetime_epoch(filetime):
    return (filetime - FILETIME_EPOCH) / 1e7


def _iso_epoch(text):
    """An ISO 8601 UTC time as Windows writes it (W6's date, an event's
    SystemTime with up to 7 fractional digits), as an epoch; None if not one."""
    if not isinstance(text, str):
        return None
    match = re.fullmatch(r"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d+))?Z?", text)
    if not match:
        return None
    try:
        moment = datetime.strptime(match.group(1), "%Y-%m-%dT%H:%M:%S")
    except ValueError:
        return None
    fraction = float("0." + match.group(2)) if match.group(2) else 0.0
    return moment.replace(tzinfo=timezone.utc).timestamp() + fraction


def _windows_date(raw):
    """A date of Windows' own update record as an epoch; None when
    unread or its 1601 'never'."""
    if raw is None or raw.startswith(str(NEVER_YEAR)):
        return None
    return _iso_epoch(raw)


def qfe_date(raw):
    """Win32_QuickFixEngineering.InstalledOn as YYYY-MM-DD: its M/D/YYYY
    form, or the 16 hex digits of a FILETIME some updates leave; None else."""
    if not isinstance(raw, str):
        return None
    text = raw.strip()
    match = _QFE_US_DATE.match(text)
    try:
        if match:
            month, day, year = (int(part) for part in match.groups())
            return date(year, month, day).isoformat()
        if _QFE_FILETIME.match(text):
            moment = datetime.fromtimestamp(
                _filetime_epoch(int(text, 16)), tz=timezone.utc
            )
            return moment.date().isoformat()
    except (ValueError, OverflowError, OSError):
        return None
    return None


# --- The sections -----------------------------------------------------------------


def _section(name, fn):
    """fn(), or None when its reads failed: a denied read is null, never a
    fact (the design's null rule)."""
    try:
        return fn()
    except Exception as e:
        log(
            f"windows_update: {name} unreadable: {type(e).__name__}: {log_safe(e)}",
            "debug",
        )
        return None


def _os(backend):
    key = backend.key(CURRENT_VERSION, OS_VALUES)
    if not key["exists"]:
        return None
    values = key["values"]
    return {
        "build": _scrub(values.get("CurrentBuild"), SHORT_MAX),
        "ubr": _int(values.get("UBR")),
        "edition_id": _scrub(values.get("EditionID"), SHORT_MAX),
        "installation_type": _scrub(values.get("InstallationType"), SHORT_MAX),
        "display_version": _scrub(values.get("DisplayVersion"), SHORT_MAX),
        "product_type": _int(backend.product_type()),
        # Where Windows records hotpatch enrollment is not known (S-A14):
        # null, unread, never "not enrolled".
        "hotpatch": None,
    }


def _source(backend):
    policy = backend.key(POLICY, ("WUServer", *POLICY_INTS, "TargetReleaseVersionInfo"))
    au = backend.key(POLICY_AU, tuple(POLICY_AU_INTS))
    settings = backend.key(UPDATE_POLICY, tuple(UPDATE_POLICY_INTS))
    raw_server = policy["values"].get("WUServer") if policy["exists"] else None
    server = wu_server(raw_server)
    source = {
        "wu_server_set": isinstance(raw_server, str) and bool(raw_server.strip()),
        "wu_server": server["label"] if server else None,
        "wu_server_key": server["key"] if server else None,
    }
    for key, table in (
        (policy, POLICY_INTS),
        (au, POLICY_AU_INTS),
        (settings, UPDATE_POLICY_INTS),
    ):
        values = key["values"] if key["exists"] else {}
        for name, field in table.items():
            source[field] = _int(values.get(name))
            if field == "target_release_version":
                source["target_release_version_info"] = _scrub(
                    values.get("TargetReleaseVersionInfo"), SHORT_MAX
                )
    source["wuauserv_start"] = _section(
        "wuauserv", lambda: START_TYPES.get(backend.wuauserv_start())
    )
    return source


def _automatic(backend, now, identities):
    """Windows' own automatic-update record (W6): its last successful search
    and install as ages, null for its 1601 'never'."""
    results = backend.au_results()
    automatic = {}
    for field, name in (
        ("last_search_success_age_s", "last_search"),
        ("last_installation_success_age_s", "last_install"),
    ):
        raw = results.get(name)
        identities[f"au_{name}"] = raw
        moment = _windows_date(raw)
        automatic[field] = None if moment is None else _age(moment, now)
    return automatic


def _new_service(service_id):
    return {
        "service_id": service_id,
        "last_success": None,
        "automatic_success": None,
        "last_failure": None,
        "failure_streak_age_s": None,
        "successes_24h": 0,
        "failures_24h": 0,
    }


def _record_identity(record):
    return [record["record_id"], record.get("time")]


def _events(backend, now, identities, truncated):
    """The Operational log's searches and failures, per service id (W7):
    every client's, and apart from them what Windows' own automatic search
    found (`automatic_success`), the event at its date."""
    log_read = backend.operational(MAX_RECORDS)
    records = log_read["records"]
    truncated["scan_records"] = bool(log_read["truncated"])
    # A RecordId restarts at 1 when the log is cleared, so each identity
    # carries its record's time too: a new event can never reuse an old id's
    # hash.
    identities["operational"] = [
        _record_identity(records[0]) if records else None,
        _record_identity(records[-1]) if records else None,
    ]
    # As _automatic read it just before; absent when it could not.
    searched = _windows_date(identities.get("au_last_search"))
    ranks = {}
    services = {}
    seen_success = set()
    oldest = None
    for record in records:  # newest first
        moment = _iso_epoch(record.get("time"))
        if moment is not None:
            oldest = moment if oldest is None else min(oldest, moment)
        if record["event_id"] not in (EVENT_FOUND, EVENT_FAILED):
            continue
        if moment is None:
            # A search event without a time cannot be placed: the section
            # no longer holds every search, a floor, never complete.
            truncated["scan_records"] = True
            continue
        data = record.get("data") or {}
        service_id = _guid(data.get(DATA_SERVICE))
        entry = services.setdefault(service_id, _new_service(service_id))
        recent = now - moment <= DAY
        if record["event_id"] == EVENT_FOUND:
            entry["successes_24h"] += recent
            success = {
                "age_s": _age(moment, now),
                "found": _int(data.get(DATA_COUNT)),
            }
            if searched is not None:
                # Another client may search in the same seconds, and nothing in
                # the log tells the two apart: an unread count, then the
                # highest, then the nearest, so a 0 means that both found none.
                gap = abs(moment - searched)
                rank = (success["found"] is None, success["found"] or 0, -gap)
                if gap <= AUTOMATIC_WITHIN and rank > ranks.get(service_id, ()):
                    ranks[service_id] = rank
                    entry["automatic_success"] = success
            if entry["last_success"] is None:
                entry["last_success"] = success
                identities[f"success:{service_id}"] = _record_identity(record)
                seen_success.add(service_id)
            continue
        entry["failures_24h"] += recent
        if entry["last_failure"] is None:
            entry["last_failure"] = {
                "age_s": _age(moment, now),
                "hresult": _hresult(data.get(DATA_ERROR)),
            }
            identities[f"failure:{service_id}"] = _record_identity(record)
        if service_id not in seen_success:
            # Newest first: the last failure seen before the newest success is
            # the oldest one since it, the streak's start (S-A5).
            entry["failure_streak_age_s"] = _age(moment, now)
    ordered = sorted(
        services.values(),
        key=lambda s: (s["service_id"] is None, s["service_id"] or ""),
    )
    truncated["scan_services"] = len(ordered) > MAX_SERVICES
    return {
        "records": len(records),
        "oldest_age_s": None if oldest is None else _age(oldest, now),
        "services": ordered[:MAX_SERVICES],
    }


def _key_signal(backend, path, now, identities, name):
    """(present, age_s) of a key whose mere existence is the signal."""
    key = backend.key(path, ())
    identities[name] = key.get("last_write") if key["exists"] else None
    if not key["exists"]:
        return False, None
    return True, _age(_filetime_epoch(key["last_write"]), now)


def _reboot(backend, now, identities):
    reads = {}

    def read(name, fn):
        try:
            reads[name] = fn()
        except Exception as e:
            log(
                f"windows_update: reboot {name} unreadable: {type(e).__name__}: {log_safe(e)}",
                "debug",
            )
            reads[name] = None

    read("system_info", lambda: bool(backend.system_info_reboot()))
    read(
        "wu",
        lambda: _key_signal(
            backend, WU_REBOOT_REQUIRED, now, identities, "wu_reboot_key"
        ),
    )
    read(
        "cbs",
        lambda: _key_signal(
            backend, CBS_REBOOT_PENDING, now, identities, "cbs_reboot_key"
        ),
    )
    read("renames", lambda: _rename_count(backend))
    read("computer_rename", lambda: bool(backend.computer_rename_pending()))
    if all(value is None for value in reads.values()):
        return None
    wu = reads["wu"] or (None, None)
    cbs = reads["cbs"] or (None, None)
    return {
        "system_info": reads["system_info"],
        "wu_reboot_required": wu[0],
        "wu_reboot_required_age_s": wu[1],
        "cbs_reboot_pending": cbs[0],
        "cbs_reboot_pending_age_s": cbs[1],
        "pending_file_renames": reads["renames"],
        "computer_rename_pending": reads["computer_rename"],
    }


def _rename_count(backend):
    """The operations queued for the restart (W10): each is a source then a
    target, empty for a delete. A count, never a path."""
    pairs = 0
    for name in RENAME_VALUES:
        # Each value is its own list of pairs: a delete at its end may lack
        # its empty target, so each one rounds up on its own.
        strings = backend.multi_sz_count(SESSION_MANAGER, name) or 0
        pairs += (strings + 1) // 2
    return pairs


def _installed_kbs(backend, truncated):
    rows = _bounded_qfe(backend)
    if rows is None:
        return None
    kbs = {}
    for row in rows:
        raw = row.get("id")
        # An id longer than the cap would be cut, and two cut ids could merge
        # into one: it is unreadable, never shortened.
        whole = isinstance(raw, str) and len(raw.strip()) <= SHORT_MAX
        kb = _scrub(raw, SHORT_MAX) if whole else None
        if kb is None:
            # A row with no usable id cannot be shipped, so the list no
            # longer holds every installed update: a floor, never complete.
            truncated["installed_kbs"] = True
            continue
        entry = {
            "id": kb,
            "description": _scrub(row.get("description"), SHORT_MAX),
            "installed_on": qfe_date(row.get("installed_on")),
        }
        kbs.setdefault(kb, entry)
    ordered = [kbs[kb] for kb in sorted(kbs)]
    if len(ordered) > MAX_INSTALLED_KBS:
        truncated["installed_kbs"] = True
    return ordered[:MAX_INSTALLED_KBS]


def _bounded_qfe(backend):
    """backend.qfe() within QFE_TIMEOUT, None past it (a gap: the rest
    ships), and None while an earlier one abandoned there still runs."""
    global _stalled_qfe
    if _stalled_qfe is not None and _stalled_qfe.is_alive():
        log("windows_update: an earlier installed-updates read still runs", "debug")
        return None
    _stalled_qfe = None
    try:
        return call_bounded(backend.qfe, QFE_TIMEOUT, name="windows-update-qfe")
    except WorkerTimeout as stalled:
        _stalled_qfe = stalled.worker
        log(
            f"windows_update: Win32_QuickFixEngineering did not answer within "
            f"{QFE_TIMEOUT}s; installed_kbs is null",
            "error",
        )
        return None
    except Exception as e:
        log(
            f"windows_update: installed updates unreadable: {type(e).__name__}: {log_safe(e)}",
            "debug",
        )
        return None


def fit_budget(payload, budget=BODY_BUDGET):
    """Cut the lists from the end of the design's size order until the body
    fits: the helper's hidden updates, then its pending ones, then
    installed_kbs, each from its end, naming each cut (`pending.truncated`,
    the top-level `truncated`). The body is measured as the synchronizer
    encodes it (payload_json.encode), with room for the hashes added after:
    the payload's, and the pending section's when there is one."""
    room = HASH_ROOM
    if isinstance(payload.get("pending"), dict):
        room += PENDING_HASH_ROOM

    def size():
        return len(payload_json.encode(payload)) + room

    pending = payload.get("pending")
    cuts = []
    if isinstance(pending, dict):
        cuts += [
            (pending, "hidden", pending["truncated"]),
            (pending, "updates", pending["truncated"]),
        ]
    cuts.append((payload, "installed_kbs", payload["truncated"]))
    for holder, name, flags in cuts:
        rows = holder.get(name)
        while isinstance(rows, list) and rows and size() > budget:
            half = len(rows) // 2
            del rows[half:]
            flags[name] = True
    return payload


# --- The helper's snapshot (WIN.3) ----------------------------------------------------

HELPER_FIELDS = ("status", "reason", "hresult", "age_s", "run_id", "source_key")
SEARCH_REASONS = ("search_failed", "timeout")


def _helper_status(status, reason=None, snapshot=None, now=None, hresult=None):
    helper = dict.fromkeys(HELPER_FIELDS)
    helper.update(status=status, reason=reason, hresult=hresult)
    if snapshot is not None:
        written = snapshot["written_at"]
        helper["age_s"] = _age(written, now) if written <= now else None
        helper["run_id"] = snapshot["run_id"]
        helper["source_key"] = snapshot["source_key"]
    return helper


def _pending_row(row, now):
    """A snapshot row as sent: strings scrubbed, the deadline a signed age
    (negative for a deadline ahead), never a timestamp."""
    deadline = row["deadline"]
    return {
        "update_id": row["update_id"],
        "revision": row["revision"],
        "kb": list(row["kb"]),
        "title": _scrub(row["title"]),
        "categories": [
            {
                "id": c["id"],
                "name": _scrub(c["name"], SHORT_MAX),
                "type": _scrub(c["type"], SHORT_MAX),
            }
            for c in row["categories"]
        ],
        "cut": row["cut"],
        "msrc_severity": _scrub(row["msrc_severity"], SHORT_MAX),
        "type": row["type"],
        "reboot_behavior": row["reboot_behavior"],
        "downloaded": row["downloaded"],
        "mandatory": row["mandatory"],
        "browse_only": row["browse_only"],
        "auto_select": row["auto_select"],
        "deadline_age_s": None if deadline is None else int(now - deadline),
        "max_download_bytes": row["max_download_bytes"],
    }


def _check_block(check, now):
    return {
        "run_id": check["run_id"],
        "age_s": _age(check["checked_at"], now),
        "outcome": check["outcome"],
        "hresult": check["hresult"],
        "found": check["found"],
        "duration_s": check["duration_s"],
        "service_id": check["service_id"],
        "server_selection": check["server_selection"],
        "source_key": check["source_key"],
    }


def helper_sections(raw, now):
    """(helper, check, pending, deadlines) from what backend.snapshot() read:
    ("absent", None), ("untrusted", reason), ("unreadable", None),
    ("too_large", None) or ("data", bytes). `deadlines` holds each pending
    row's deadline as the snapshot dates it (the hash's identity for the
    signed age), {"updates": [...], "hidden": [...]}."""
    kind, value = raw
    if kind == "absent":
        return _helper_status("absent"), None, None, None
    if kind == "untrusted":
        return _helper_status("untrusted", value), None, None, None
    if kind != "data":
        return _helper_status("error", kind), None, None, None
    try:
        snapshot = json.loads(value)
        common.check_snapshot(snapshot)
    except (ValueError, RecursionError):
        return _helper_status("error", "malformed"), None, None, None
    written = snapshot["written_at"]
    if written > now + common.FUTURE_TOLERANCE:
        return _helper_status("stale", "ahead", snapshot, now), None, None, None
    if now - written > common.STALE_AFTER:
        return _helper_status("stale", "old", snapshot, now), None, None, None
    check = _check_block(snapshot["check"], now) if snapshot["check"] else None
    search = snapshot["search"]
    if search["outcome"] == "error":
        helper = _helper_status(
            "error", search["reason"], snapshot, now, search["hresult"]
        )
        return helper, check, None, None
    pending = {
        "hash": None,
        "updates": [_pending_row(row, now) for row in search["updates"]],
        "hidden": [_pending_row(row, now) for row in search["hidden"]],
        "truncated": dict(search["truncated"]),
    }
    deadlines = {
        name: [row["deadline"] for row in search[name]]
        for name in ("updates", "hidden")
    }
    return _helper_status("ok", None, snapshot, now), check, pending, deadlines


def pending_hash(pending, deadlines):
    """The pending section's own hash: its content without the signed ages,
    with the deadlines they are measured from, so a new snapshot that lists
    the same updates hashes the same and an age that only grew changes
    nothing."""
    material = {"truncated": pending["truncated"]}
    for name in ("updates", "hidden"):
        material[name] = [
            {
                **{k: v for k, v in row.items() if k != "deadline_age_s"},
                "deadline": deadline,
            }
            for row, deadline in zip(pending[name], deadlines[name])
        ]
    return apt_state.section_hash(material)


def collect(backend, pending=False):
    """One read: the full payload {hash, status: ok, manager, os, source,
    scans, reboot, installed_kbs, truncated}. A section whose reads failed is
    null; the rest ships. Under G3 (`pending`) the helper's snapshot is read
    too (once, never otherwise) and the payload carries `helper` (always an
    object), `check` and `pending` (null when nothing was read), in the
    design's size order."""
    now = backend.now()
    identities = {}
    truncated = {"installed_kbs": False, "scan_services": False, "scan_records": False}
    payload = {
        "status": "ok",
        "manager": MANAGER,
        "os": _section("os", lambda: _os(backend)),
        "source": _section("source", lambda: _source(backend)),
        "scans": {
            "automatic": _section(
                "automatic", lambda: _automatic(backend, now, identities)
            ),
            "events": _section(
                "events", lambda: _events(backend, now, identities, truncated)
            ),
        },
        "reboot": _reboot(backend, now, identities),
    }
    deadlines = None
    if pending:
        helper, check, section, deadlines = helper_sections(_snapshot(backend), now)
        payload.update(helper=helper, check=check)
        identities["helper_run_id"] = helper["run_id"]
        identities["check_run_id"] = check["run_id"] if check else None
    payload["installed_kbs"] = _installed_kbs(backend, truncated)
    if pending:
        payload["pending"] = section
    payload["truncated"] = truncated
    fit_budget(payload)
    if deadlines is not None:
        payload["pending"]["hash"] = pending_hash(payload["pending"], deadlines)
    view = payload
    if pending and payload["pending"] is not None:
        view = {**payload, "pending": {"hash": payload["pending"]["hash"]}}
    digest = apt_state.payload_hash(view, identities)
    return {"hash": digest, **payload}


def _snapshot(backend):
    """What backend.snapshot() read; a failure of its own is `unreadable`."""
    try:
        return backend.snapshot()
    except Exception as e:
        log(
            f"windows_update: the helper's snapshot: {type(e).__name__}: {log_safe(e)}",
            "debug",
        )
        return ("unreadable", None)


def _error(reason):
    return {"status": "error", "reason": reason, "manager": MANAGER}


def _unavailable():
    return {"status": "unavailable", "manager": MANAGER}


# --- The Windows side ---------------------------------------------------------------


class WindowsBackend:
    """The reads, through pywin32, winreg and ctypes, each answering plain
    data (what the contract fixture records per scenario). Only the
    computer names and the rename list stay here: a boolean and a count leave."""

    KEY_READ = 0x20019
    KEY_WOW64_64KEY = 0x0100
    REG_MULTI_SZ = 7

    def now(self):
        return time.time()

    def snapshot(self):
        """The helper's snapshot, read through handles in its trusted
        directory (S-A1): ("data", bytes), or ("absent" | "untrusted" |
        "unreadable" | "too_large", detail)."""
        from fivenines_agent.windows_update_files import (
            Api,
            HelperDirectory,
            Missing,
            Refused,
            TooLarge,
        )

        try:
            with HelperDirectory(Api()) as directory:
                return "data", directory.read(
                    common.SNAPSHOT_NAME, common.SNAPSHOT_MAX_BYTES
                )
        except Missing:
            return "absent", None
        except Refused as refusal:
            return "untrusted", refusal.reason
        except TooLarge:
            return "too_large", None
        except OSError:
            return "unreadable", None

    def product_type(self):
        # getattr: the function exists on Windows only.
        return getattr(sys, "getwindowsversion")().product_type

    def _open(self, winreg, path):
        return winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE, path, 0, self.KEY_READ | self.KEY_WOW64_64KEY
        )

    def key(self, path, names):
        """{exists, last_write (FILETIME), values {name: str or int}} for an
        HKLM key; {exists: False} when there is none. A value of another type
        reads None; an unset one is left out."""
        winreg = importlib.import_module("winreg")

        try:
            handle = self._open(winreg, path)
        except FileNotFoundError:
            return {"exists": False}
        try:
            values = {}
            for name in names:
                try:
                    value, kind = winreg.QueryValueEx(handle, name)
                except FileNotFoundError:
                    continue
                if kind in (winreg.REG_DWORD, winreg.REG_QWORD) or kind in (
                    winreg.REG_SZ,
                    winreg.REG_EXPAND_SZ,
                ):
                    values[name] = value
                else:
                    values[name] = None
            return {
                "exists": True,
                "last_write": winreg.QueryInfoKey(handle)[2],
                "values": values,
            }
        finally:
            winreg.CloseKey(handle)

    def multi_sz_count(self, path, name):
        """How many strings a REG_MULTI_SZ value holds, empty ones included
        (winreg stops at the first empty one), None when it is not set."""
        import ctypes
        from ctypes import wintypes

        advapi = getattr(ctypes, "WinDLL")("advapi32", use_last_error=True)
        handle = wintypes.HKEY()
        rc = advapi.RegOpenKeyExW(
            wintypes.HKEY(0x80000002),
            path,
            0,
            self.KEY_READ | self.KEY_WOW64_64KEY,
            ctypes.byref(handle),
        )
        if rc:
            raise OSError(rc, "RegOpenKeyExW failed")
        try:
            size = wintypes.DWORD(0)
            kind = wintypes.DWORD(0)
            rc = advapi.RegQueryValueExW(
                handle, name, None, ctypes.byref(kind), None, ctypes.byref(size)
            )
            if rc == 2:  # ERROR_FILE_NOT_FOUND
                return None
            if not rc and kind.value != self.REG_MULTI_SZ:
                # Any other type is not a list of operations: unread, never
                # a count made of its bytes.
                raise OSError(f"{name} is not REG_MULTI_SZ (type {kind.value})")
            buffer = ctypes.create_string_buffer(size.value)
            if not rc:
                rc = advapi.RegQueryValueExW(
                    handle, name, None, None, buffer, ctypes.byref(size)
                )
            if rc:
                raise OSError(rc, "RegQueryValueExW failed")
            return multi_sz_strings(buffer.raw[: size.value])
        finally:
            advapi.RegCloseKey(handle)

    def computer_rename_pending(self):
        names = []
        for path in (ACTIVE_COMPUTER_NAME, COMPUTER_NAME):
            read = self.key(path, ("ComputerName",))
            names.append(read["values"].get("ComputerName") if read["exists"] else None)
        if None in names:
            raise OSError("a computer name is unreadable")
        return names[0].casefold() != names[1].casefold()

    def au_results(self):
        import win32com.client

        results = win32com.client.Dispatch("Microsoft.Update.AutoUpdate").Results
        return {
            "last_search": vt_date(results.LastSearchSuccessDate),
            "last_install": vt_date(results.LastInstallationSuccessDate),
        }

    def system_info_reboot(self):
        import win32com.client

        return bool(
            win32com.client.Dispatch("Microsoft.Update.SystemInfo").RebootRequired
        )

    def wuauserv_start(self):
        import win32service

        scm = win32service.OpenSCManager(None, None, 0x0001)  # SC_MANAGER_CONNECT
        try:
            service = win32service.OpenService(scm, "wuauserv", 0x0001)  # QUERY_CONFIG
            try:
                return win32service.QueryServiceConfig(service)[1]
            finally:
                win32service.CloseServiceHandle(service)
        finally:
            win32service.CloseServiceHandle(scm)

    def operational(self, limit):
        """{records: [{record_id, event_id, time, data}], truncated}, newest
        first; `data` holds the EventData of the search events only."""
        import win32evtlog

        query = win32evtlog.EvtQuery(
            OPERATIONAL_LOG,
            win32evtlog.EvtQueryChannelPath | win32evtlog.EvtQueryReverseDirection,
            "*",
        )
        records = []
        # Every event retrieved counts against the limit, one that does not
        # parse included: the bound is on the work, and a log of unparsable
        # records is still a log the reach does not cover.
        scanned = 0
        unparsed = False
        while scanned <= limit:
            batch = win32evtlog.EvtNext(query, 100)
            if not batch:
                break
            for event in batch:
                scanned += 1
                if scanned > limit:
                    break
                record = event_record(
                    win32evtlog.EvtRender(event, win32evtlog.EvtRenderEventXml)
                )
                if record is None:
                    # A record that does not parse is a search that may be
                    # missing: the read is a floor, like a capped one.
                    unparsed = True
                else:
                    records.append(record)
        return {"records": records, "truncated": scanned > limit or unparsed}

    def system_log(self, query, newest_first=False):
        """The System log's events `query` selects, oldest first unless
        `newest_first`, each (event_record's answer, its XML), read as they
        are asked for; (None, None) for one that _render gives up on, so that one
        damaged event never hides the others."""
        import win32evtlog

        order = (
            win32evtlog.EvtQueryReverseDirection
            if newest_first
            else win32evtlog.EvtQueryForwardDirection
        )
        found = win32evtlog.EvtQuery(
            SYSTEM_LOG, win32evtlog.EvtQueryChannelPath | order, query
        )
        while batch := win32evtlog.EvtNext(found, 100):
            for event in batch:
                xml = _render(event)
                yield event_record(xml), xml

    def qfe(self):
        import pythoncom
        import win32com.client

        pythoncom.CoInitializeEx(pythoncom.COINIT_MULTITHREADED)
        # Every COM reference (the service, the query's result, its last row)
        # goes before CoUninitialize, on an error too: a Release after it is
        # undefined behaviour, and a native fault there ends the agent.
        service = rows = row = None
        try:
            service = win32com.client.GetObject(r"winmgmts:\\.\root\cimv2")
            rows = service.ExecQuery(
                "SELECT HotFixID, Description, InstalledOn FROM "
                "Win32_QuickFixEngineering"
            )
            kbs = []
            for row in rows:
                kbs.append(
                    {
                        "id": row.HotFixID,
                        "description": row.Description,
                        "installed_on": row.InstalledOn,
                    }
                )
            return kbs
        except Exception as e:
            # Its traceback, and any error chained to it, holds the frames
            # that held the COM objects: dropped too, before uninitialize.
            e.__traceback__ = e.__context__ = e.__cause__ = None
            raise
        finally:
            service = rows = row = None
            pythoncom.CoUninitialize()


def multi_sz_strings(raw):
    """The number of strings in a REG_MULTI_SZ's bytes (UTF-16LE strings,
    each NUL-terminated, then one more NUL), empty ones included."""
    text = raw.decode("utf-16-le", errors="replace")
    if len(raw) % 2:
        text = text[:-1]
    if not text.strip("\x00"):
        # Only terminators: an empty list.
        return 0
    if text.endswith("\x00\x00"):
        text = text[:-1]
    return len(text.split("\x00")) - (1 if text.endswith("\x00") else 0)


def vt_date(value):
    """An AutoUpdate.Results date (a VT_DATE, UTC on Windows' side, W6) as
    YYYY-MM-DDTHH:MM:SS, whatever time zone pywin32 stamps on it."""
    if value is None:
        return None
    return (
        f"{value.year:04d}-{value.month:02d}-{value.day:02d}T"
        f"{value.hour:02d}:{value.minute:02d}:{value.second:02d}"
    )


_XML_INT = {
    "event_id": re.compile(r"<EventID(?:\s[^>]*)?>(\d{1,10})</EventID>"),
    "record_id": re.compile(r"<EventRecordID>(\d{1,20})</EventRecordID>"),
}
_XML_TIME = re.compile(r"<TimeCreated SystemTime=['\"]([^'\"]{1,40})['\"]")
_XML_DATA = re.compile(r"<Data Name=['\"]([A-Za-z]{1,32})['\"]>([^<]{0,128})</Data>")


def _render(event):
    """An event's XML, asked a second time RENDER_RETRY later when the first
    fails (a passing refusal must not lose an update); None when both do."""
    import win32evtlog

    try:
        return win32evtlog.EvtRender(event, win32evtlog.EvtRenderEventXml)
    except Exception:
        time.sleep(RENDER_RETRY)
    try:
        return win32evtlog.EvtRender(event, win32evtlog.EvtRenderEventXml)
    except Exception:
        return None


def event_record(xml):
    """An event's XML (EvtRender) as {record_id, event_id, time, data}: the
    XML Windows renders has a fixed shape, read with patterns (no parser over
    a log's text). None when it carries no id."""
    if not isinstance(xml, str):
        return None
    found = {name: pattern.search(xml) for name, pattern in _XML_INT.items()}
    if not all(found.values()):
        return None
    record = {name: int(match.group(1)) for name, match in found.items()}
    time_match = _XML_TIME.search(xml)
    record["time"] = time_match.group(1) if time_match else None
    data = {}
    if record["event_id"] in (EVENT_FOUND, EVENT_FAILED):
        for name, value in _XML_DATA.findall(xml):
            if name in (DATA_COUNT, DATA_ERROR, DATA_SERVICE):
                data[name] = value
    record["data"] = data
    return record


# --- The pass -------------------------------------------------------------------------


def _pass(backend, pending):
    import pythoncom

    pythoncom.CoInitializeEx(pythoncom.COINIT_MULTITHREADED)
    try:
        return collect(backend, pending)
    finally:
        pythoncom.CoUninitialize()


def with_history(payload, events, truncated):
    """The payload with what Windows installed (null when unread) and whether
    more waits, both under its hash. The list has its own bound
    (MAX_EVENTS_BYTES), apart from the body budget."""
    section = {"history_events": events, "truncated": truncated}
    return {
        **payload,
        "hash": apt_state.section_hash({"payload": payload["hash"], **section}),
        "history_events": events,
        "truncated": {**payload["truncated"], "history_events": truncated},
    }


def read(backend=None, pending=False, history=None):
    """One bounded pass: the full payload, or {status: error, reason:
    timeout} when it outlived PASS_TIMEOUT or an earlier abandoned one still
    runs. `pending`: G3, the helper's sections too. `history` (an
    UpdateHistory): what Windows installed too, read once the pass has
    answered and under its own bound, so nothing the log does can cost the
    rest of the payload."""
    global _stalled_pass
    if _stalled_pass is not None and _stalled_pass.is_alive():
        log("windows_update: an earlier read still runs; not starting another", "error")
        return _error("timeout")
    _stalled_pass = None
    backend = backend if backend is not None else WindowsBackend()
    try:
        payload = call_bounded(
            lambda: _pass(backend, pending), PASS_TIMEOUT, name="windows-update"
        )
    except WorkerTimeout as stalled:
        _stalled_pass = stalled.worker
        log(f"windows_update: the read did not finish within {PASS_TIMEOUT}s", "error")
        return _error("timeout")
    if history is None:
        return payload
    return with_history(payload, *history.read(backend))


def _asked_history(asked, history):
    """read()'s `history` argument, only when the server asked for it."""
    return {"history": history} if asked else {}


def dry_run_payload(config=None):
    """--dry-run: one read, printed with the tick's data (the helper's
    sections when the config carries G3; the last entries of what Windows
    installed when it carries `windows_update_events`, no cursor read or
    written)."""
    if not available():
        return _unavailable()
    history = _asked_history(events_requested(config), UpdateHistory(newest=True))
    return read(pending=pending_requested(config), **history)


def probe_access(com=True):
    """(available, reason) for the `windows_update` capability: the reader's
    registry open and its COM read answer, within PROBE_TIMEOUT. `com` False
    (the `windows_update` key off, N4) skips the COM read: an AutoUpdate read
    can demand-start a manual wuauserv, which a host that never asked for
    the reader should not see; the capability then reads the registry
    alone, until a probe made with the key on reads COM too."""
    global _stalled_probe
    if not available():
        return False, "pywin32 not installed"
    if _stalled_probe is not None and _stalled_probe.is_alive():
        return False, "an earlier Windows Update probe is still blocked"
    _stalled_probe = None

    def probe():
        import pythoncom

        pythoncom.CoInitializeEx(pythoncom.COINIT_MULTITHREADED)
        try:
            backend = WindowsBackend()
            if not backend.key(CURRENT_VERSION, ("CurrentBuild",))["exists"]:
                raise OSError("CurrentVersion key missing")
            if com:
                backend.au_results()
        finally:
            pythoncom.CoUninitialize()

    try:
        call_bounded(probe, PROBE_TIMEOUT, name="windows-update-probe")
    except WorkerTimeout as stalled:
        _stalled_probe = stalled.worker
        return False, f"Windows Update did not answer within {PROBE_TIMEOUT}s"
    except Exception as e:
        return False, f"Windows Update unreadable: {type(e).__name__}: {e}"
    return True, None


# --- The worker ---------------------------------------------------------------------


class WindowsUpdateWorker(AptStateWorker):
    """The AptStateWorker skeleton (schedule, wakes, POST and retries) reading
    Windows Update: hourly, 10 minutes after a failed POST, idle until the
    config carries `windows_update`."""

    def __init__(self, send_fn):
        super().__init__(send_fn)
        self.name = "windows-update"
        self._pending = False
        self._events = False
        self._history = UpdateHistory(os.path.join(config_dir(), CURSOR_FILE))

    def update(self, config, journal_readable):
        enabled = windows_update_requested(config)
        pending = pending_requested(config)
        events = events_requested(config)
        with self._lock:
            self._config = config
            # A read now when the key appears, and when G3 or the history's
            # key appears beside it or goes (their sections need not wait an
            # hour, and a read made under a key since removed is posted by
            # none).
            newly = (
                (enabled and not self._enabled)
                or pending != self._pending
                or events != self._events
            )
            self._enabled = enabled
            self._pending = pending
            self._events = events
            if newly:
                self._next_run = 0.0
                self._wakes += 1
        if newly:
            self._wake.set()

    def _switched_off(self):
        with self._lock:
            enabled = self._enabled
        return self._stop_event.is_set() or not enabled

    def message(self, config, journal_readable):
        """What this cycle posts, or None when there is nothing to post."""
        if self._switched_off():
            return None
        if not available():
            if self._switched_off():
                return None
            sent = self._unavailable_sent_at
            if sent is not None and time.monotonic() - sent < UNAVAILABLE_INTERVAL:
                return None
            return _unavailable()
        self._unavailable_sent_at = None
        asked = (pending_requested(config), events_requested(config))
        payload = read(pending=asked[0], **_asked_history(asked[1], self._history))
        if self._switched_off():
            # Stopped, or switched off during the read: post nothing.
            return None
        with self._lock:
            now_asked = (self._pending, self._events)
        if now_asked != asked:
            # G3 or the history's key changed during the read: the wake it
            # made reads again under the current config.
            return None
        if payload["status"] != "ok":
            return payload
        return unchanged_message(payload, config)

    def cycle(self, config, journal_readable):
        self._history.more = False
        return super().cycle(config, journal_readable)

    def _draining(self):
        return super()._draining() or self._history.more

    def _acknowledge(self, message, response):
        """Only a message that carried the history, answered
        `history_events: "stored"`, moves its cursor."""
        super()._acknowledge(message, response)
        if "history_events" in message and acknowledged(response):
            self._history.commit()


def unchanged_message(payload, config):
    """What a full payload is sent as: {hash, unchanged: true} when the
    server stores it (its hash is the top-level `apt_state_hash`) and holds
    its pending section too; else the payload, its pending section
    {hash, unchanged: true} when the server stores that one
    (`apt_upgrade_hash`). The payload hash covers pending by its hash only,
    so a pending section the server stores under another hash is sent
    whole, never skipped by the payload-wide unchanged. Nor is a history
    with entries (the payload stored under that hash may have brought them to
    a server that did not keep them), nor one that was cut (its cursor moves
    on the server's answer, with or without entries)."""
    pending = payload.get("pending")
    stored = config.get(PENDING_HASH_KEY)
    pending_stored = not (
        isinstance(pending, dict) and stored and pending["hash"] != stored
    )
    if (
        payload["hash"] == config.get("apt_state_hash")
        and pending_stored
        and not payload.get("history_events")
        and not payload["truncated"].get("history_events")
    ):
        return {"hash": payload["hash"], "unchanged": True, "manager": MANAGER}
    if isinstance(pending, dict) and stored and pending["hash"] == stored:
        return {**payload, "pending": {"hash": pending["hash"], "unchanged": True}}
    return payload
