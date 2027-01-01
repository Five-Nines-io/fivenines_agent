import os
import re
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor

from fivenines_agent.cache import TTLCache
from fivenines_agent.debug import adopt_log_capture, current_log_capture, debug, log
from fivenines_agent.scrub import log_safe
from fivenines_agent.subprocess_utils import get_clean_env, run_privileged
from fivenines_agent.sudo_refusals import refusal_line


_cache = TTLCache()

# How long a collection's list is kept, in seconds: each array read is one
# more command sudo writes in the host's journal, and what an array is, is in
# /proc/mdstat, which costs none and is read at every tick. While it says the
# same (_mdstat_state), the arrays are read every 5 minutes (285, not 300: a
# tick a little early must not wait for the next one); when it changes (a disk
# that failed, a rebuild that starts or ends), at the tick that sees it, unless
# the last read ended less than _CHANGED_TTL ago (the server can push a 5s
# interval; short, as a read that took 40s ends late in its tick). While one of the arrays
# it names was not read (sudo refused it, or it has no /dev node, as while udev
# creates it), the list is kept a minute: that can end with nothing changed here,
# and a list without an array the server holds deletes it there.
_HEALTH_TTL = 285
_CHANGED_TTL = 10
_PARTIAL_TTL = 60
# How long a refusal of sudo is: less than a minute, so that rounds a minute
# apart, one of them a little early, ask again at each.
_REFUSAL_TTL = 55

# Data-path subprocess timeout, matching smart_storage.py. `mdadm --detail`
# against an array with a dying member can block in uninterruptible I/O --
# exactly the state this collector exists to report -- and an unbounded call
# on the single-threaded collection loop would stall it into the systemd
# watchdog (90s) and a restart loop.
_DATA_SUBPROCESS_TIMEOUT = 30

# The arrays are read side by side, at most this many at once: N arrays that
# do not answer cost the tick one timeout, not N.
_MAX_READERS = 16

# All the reads of a tick end within this, whatever the number of arrays that
# do not answer: past _MAX_READERS, a read that starts late has what is left of
# it. On the next tick an array whose mdadm is still blocked costs nothing
# (`_stalled`), and those that had the least time are read first (`_waited`).
_ALL_READS_BUDGET = 40

# mdadm version, cached for the process lifetime: it only changes on a package
# upgrade (which restarts hosts/agents in practice), and fetching it was a
# sudo spawn on every tick.
_mdadm_version = None

def get_mdadm_version():
    """Get mdadm version information (cached per process)."""
    global _mdadm_version
    if _mdadm_version is not None:
        return _mdadm_version
    try:
        result = run_privileged(
            ["sudo", "-n", "mdadm", "--version"],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            check=True,
            timeout=_DATA_SUBPROCESS_TIMEOUT,
            env=get_clean_env()
        )

        _mdadm_version = result.stdout.split('\n')[0].strip()
        return _mdadm_version
    except Exception as e:
        # Not cached: a transient failure retries on the next tick.
        log(f"Error fetching mdadm version: {e}", 'error')
        return None

def list_raid_devices():
    """List the md devices /proc/mdstat names.

    [] when there is no /proc/mdstat (the md driver is not loaded: no md
    device). Any other failure to read it raises (#329): the server reads []
    as "no array", and deletes every array it stored, its raid_status
    incident resolved, while a failed collection (null) keeps them."""
    devices = []
    try:
        with open('/proc/mdstat', 'r') as f:
            content = f.read()
    except FileNotFoundError:
        log("No /proc/mdstat: the md driver is not loaded", 'debug')
        return devices
    except Exception as e:
        log(f"Error reading /proc/mdstat: {e}; failing collection", 'error')
        raise
    lines = content.split('\n')
    if not content.startswith('Personalities') or not any(
        line.startswith('unused devices:') for line in lines
    ):
        # The kernel's md driver writes the Personalities line first and the
        # unused devices line last, always: a read without both (empty, or
        # cut before its last array) is no list of arrays.
        log(
            "/proc/mdstat lacks its Personalities or unused devices line; failing collection",
            'error',
        )
        raise ValueError("/proc/mdstat: incomplete")

    for line in lines:
        if line.startswith('md'):
            device = '/dev/' + line.split()[0]
            devices.append(device)
    return devices

# A resync, recovery, reshape or check under way, as /proc/mdstat draws it:
# "[==>..................]  recovery = 12.6% (37043392/292945152) finish=...".
_MDSTAT_PROGRESS = re.compile(r"\[=*>?\.*\]\s*(\w+)\s*=")

# The list kept in _cache: what /proc/mdstat said when it was read, and how
# long it is kept while that stays the same.
_kept: list = [None, _HEALTH_TTL]
# Whether the last collection read every array /proc/mdstat names.
_all_read: list = [False]


def _mdstat_state():
    """What /proc/mdstat says of the arrays, without what moves while nothing
    happens to them: how far a resync is, and the pages of a write bitmap.
    None when it cannot be read, or is not there."""
    try:
        with open('/proc/mdstat', 'r') as f:
            lines = [line.strip() for line in f]
    except Exception:
        # list_raid_devices says why.
        return None
    state = []
    for line in lines:
        if line.startswith('bitmap:'):
            continue
        progress = _MDSTAT_PROGRESS.match(line)
        state.append(progress.group(1) if progress else line)
    return state


def _parse_size_with_units(size_str):
    """Parse size string with units and return numeric value."""
    if not size_str:
        return None

    # Extract the numeric part
    match = re.match(r'(\d+)', size_str)
    if match:
        return int(match.group(1))
    return None

def _parse_timestamp(timestamp_str):
    """Parse timestamp string and return epoch time."""
    if not timestamp_str:
        return None

    try:
        import datetime
        dt = datetime.datetime.strptime(timestamp_str, "%a %b %d %H:%M:%S %Y")
        return int(dt.timestamp())
    except (ValueError, AttributeError):
        return None


# The last failed read of each array, (kind, detail): an array whose read
# fails the same way on every tick is logged at error once, then at debug
# while it does; a read that works, or a failure of another kind, logs again.
_last_failure: dict = {}


def _log_failure(device, failure, message):
    repeated = _last_failure.get(device) == failure
    _last_failure[device] = failure
    log(message, 'debug' if repeated else 'error')


# What an array /proc/mdstat lists says instead of its state when its
# `mdadm --detail` failed: {"device", "read_error"}, nothing else. The server
# keeps what it read last, the incident on it included, and the other arrays
# report (before #421 one failed read made the whole collection null).
READ_ERROR_TIMEOUT = "timeout"  # no answer in time (_DATA_SUBPROCESS_TIMEOUT)
READ_ERROR_REFUSED = "refused"  # sudo refuses an array listed before
READ_ERROR_FAILED = "failed"  # mdadm exited non-zero, or the node is gone
READ_ERROR_UNPARSABLE = "unparsable"

# The arrays this process has listed, read or with a read_error, while
# /proc/mdstat keeps listing them: the server holds them, so one of them is
# never left out later (a sudoers rule removed, an sssd backend answering "a
# password is required" while it is down, a node udev is recreating): it is
# listed with a read_error instead. An array mdstat no longer lists is
# forgotten (the list no longer names it either), so a new array reusing its
# name starts afresh. An agent restarted meanwhile has forgotten them all
# (known limit).
_listed_arrays: set = set()
# The worker still blocked in an array's `sudo mdadm --detail` after its
# timeout (run_privileged abandons it, bounded.py): while it lives, that array
# reads timeout and no second mdadm is started on it.
_stalled: dict = {}
# How many reads in a row had less than _DATA_SUBPROCESS_TIMEOUT for an array,
# and did not end in it: the reads of the next tick begin with the arrays that
# waited longest, or past two groups of slow arrays the others would never be
# read.
_waited: dict = {}
# The arrays left out of this collection because sudo refused them: when there
# is one and no array was read, the collection fails rather than ship a list
# without it (sudo refusing everything is a policy backend down as often as
# no rule).
_refused_arrays: set = set()
# When sudo last refused each array, and its line: it is not asked again for
# _REFUSAL_TTL, also when the list is not kept (an array beside it not read, or
# none read at all), since a refusal can mail root.
_refusals: dict = {}


def _has_node(device):
    """Whether the array has a /dev node; any error but its absence raises."""
    try:
        os.stat(device)
    except FileNotFoundError:
        return False
    return True


def _unreadable(device, read_error):
    """The entry of an array whose read failed (see READ_ERROR_TIMEOUT)."""
    _listed_arrays.add(device)
    return {"device": device.split('/')[-1], "read_error": read_error}


def _refused(device, refused):
    """The entry of an array whose read sudo refused, or None (see
    get_raid_info)."""
    listed = device in _listed_arrays
    outcome = "it was read before, reported as not read" if listed else "not monitored"
    _log_failure(
        device,
        ("refused", refused),
        f"sudo refused mdadm --detail {device} ({log_safe(refused)}):"
        f" {outcome}; re-run the installer with --with-sudoers to write"
        " a rule for it",
    )
    if listed:
        return _unreadable(device, READ_ERROR_REFUSED)
    _refused_arrays.add(device)
    return None


def get_raid_info(device, deadline=None):
    """Get comprehensive RAID device information using mdadm, before
    `deadline` (time.monotonic) when there is one.

    An array whose read fails is {"device", "read_error"}: mdadm gave no
    answer in time, exited non-zero, or answered what cannot be parsed.

    None, the array left out of the list, when it is not this host's to
    read: no /dev node (a container sees the host's /proc/mdstat, not its
    devices), or sudo refused `mdadm --detail` on it (it never ran: no
    sudoers rule names this array, e.g. one created after --with-sudoers
    wrote exact entries under sudo-rs). One this process has listed
    (`_listed_arrays`: the server holds it, and would delete it) carries a
    read_error then. Any other failure (sudo cannot be started) raises, and
    the collection fails."""
    if not _has_node(device):
        if device in _listed_arrays:
            _log_failure(
                device,
                ("no node",),
                f"{device} was read but has no device node now; reported as not read",
            )
            return _unreadable(device, READ_ERROR_FAILED)
        log(f"{device} is listed by /proc/mdstat but has no device node: not read", 'debug')
        return None
    refused_at, refused = _refusals.get(device, (None, None))
    if refused_at is not None:
        if time.monotonic() - refused_at < _REFUSAL_TTL:
            return _refused(device, refused)
        del _refusals[device]
    stalled = _stalled.get(device)
    if stalled is not None:
        if stalled.is_alive():
            log(f"mdadm --detail is still blocked on {device}: not started again", 'debug')
            return _unreadable(device, READ_ERROR_TIMEOUT)
        del _stalled[device]
    timeout = _DATA_SUBPROCESS_TIMEOUT
    if deadline is not None:
        timeout = min(timeout, deadline - time.monotonic())
        if timeout <= 0:
            _log_failure(
                device,
                ("not reached",),
                f"{device} was not reached in time, other arrays did not answer; reported as not read",
            )
            _waited[device] = _waited.get(device, 0) + 1
            return _unreadable(device, READ_ERROR_TIMEOUT)
    # Any end but a timeout cut short gives the turn back.
    waited = _waited.pop(device, 0)
    try:
        raid_info = {
            "device": device.split('/')[-1],
            "raid_level": None,
            "state": None,
            "active_devices": 0,
            "total_devices": 0,
            "failed_devices": 0,
            "spare_devices": 0,
            "working_devices": 0,
            "component_devices": [],
            "version": None,
            "creation_time": None,
            "creation_time_epoch": None,
            "update_time": None,
            "update_time_epoch": None,
            "array_size": None,
            "array_size_num": None,
            "used_dev_size": None,
            "used_dev_size_num": None,
            "chunk_size": None,
            "chunk_size_num": None,
            "events": None,
            "events_num": None,
            "name": None,
            "uuid": None,
            "persistence": None,
            "consistency_policy": None,
            "resync_status": None,
            "resync_status_percent": None,
            "check_status": None,
            "check_status_percent": None,
            "rebuild_status": None,
            "rebuild_status_percent": None,
            "preferred_minor": None,
            "physical_disks": None
        }

        detail_result = run_privileged(
            ["sudo", "-n", "mdadm", "--detail", device],
            capture_output=True, text=True, check=True,
            timeout=timeout,
            env=get_clean_env()
        )

        in_component_section = False
        device_table_lines = []

        for line in detail_result.stdout.splitlines():
            line = line.strip()

            # Check if we're entering the component devices section
            if "Number   Major   Minor   RaidDevice State" in line or "Number   Major   Minor   RaidDevice" in line:
                in_component_section = True
                device_table_lines.append(line)
                continue

            # Skip if we're not in the component section yet
            if not in_component_section:
                if " : " in line:
                    key, value = line.split(" : ", 1)
                    key = key.strip().lower()
                    key = re.sub(r'[^a-z0-9]', '_', key)
                    key = key.strip('_')
                    value = value.strip()

                    # Map common fields
                    if key == "raid_level":
                        raid_info["raid_level"] = value
                    elif key == "state":
                        raid_info["state"] = value.split(", ")
                    elif key == "active_devices":
                        raid_info["active_devices"] = int(value)
                    elif key == "total_devices":
                        raid_info["total_devices"] = int(value)
                    elif key == "failed_devices":
                        raid_info["failed_devices"] = int(value)
                    elif key == "spare_devices":
                        raid_info["spare_devices"] = int(value)
                    elif key == "working_devices":
                        raid_info["working_devices"] = int(value)
                    elif key == "version":
                        raid_info["version"] = value
                    elif key == "creation_time":
                        raid_info["creation_time"] = value
                        raid_info["creation_time_epoch"] = _parse_timestamp(value)
                    elif key == "update_time":
                        raid_info["update_time"] = value
                        raid_info["update_time_epoch"] = _parse_timestamp(value)
                    elif key == "array_size":
                        raid_info["array_size"] = value
                        raid_info["array_size_num"] = _parse_size_with_units(value)
                    elif key == "used_dev_size":
                        raid_info["used_dev_size"] = value
                        raid_info["used_dev_size_num"] = _parse_size_with_units(value)
                    elif key == "chunk_size":
                        raid_info["chunk_size"] = value
                        raid_info["chunk_size_num"] = _parse_size_with_units(value)
                    elif key == "events":
                        raid_info["events"] = value
                        raid_info["events_num"] = int(value) if value.isdigit() else None
                    elif key == "name":
                        raid_info["name"] = value
                    elif key == "uuid":
                        raid_info["uuid"] = value
                    elif key == "persistence":
                        raid_info["persistence"] = value
                    elif key == "consistency_policy":
                        raid_info["consistency_policy"] = value
                    elif key == "resync_status":
                        raid_info["resync_status"] = value
                        if "%" in value:
                            raid_info["resync_status_percent"] = int(value.split('%')[0])
                    elif key == "check_status":
                        raid_info["check_status"] = value
                        if "%" in value:
                            raid_info["check_status_percent"] = int(value.split('%')[0])
                    elif key == "rebuild_status":
                        raid_info["rebuild_status"] = value
                        if "%" in value:
                            raid_info["rebuild_status_percent"] = int(value.split('%')[0])
                    elif key == "preferred_minor":
                        raid_info["preferred_minor"] = int(value)
                    elif key == "physical_disks":
                        raid_info["physical_disks"] = int(value)
            else:
                device_table_lines.append(line)

        if device_table_lines:
            raid_info["component_devices"] = _parse_device_table(device_table_lines)

        _last_failure.pop(device, None)
        _listed_arrays.add(device)
        return raid_info

    except subprocess.TimeoutExpired as e:
        # A member disk in uninterruptible I/O, the state this collector
        # exists to report.
        worker = getattr(e, "worker", None)
        if worker is not None:
            _stalled[device] = worker
        if timeout < _DATA_SUBPROCESS_TIMEOUT:
            _waited[device] = waited + 1
        _log_failure(
            device,
            ("timeout",),
            f"mdadm --detail timed out for {device}; reported as not read",
        )
        return _unreadable(device, READ_ERROR_TIMEOUT)
    except subprocess.CalledProcessError as e:
        stderr = e.stderr or ""
        refused = refusal_line(e.returncode, stderr)
        if refused is not None:
            _refusals[device] = (time.monotonic(), refused)
            return _refused(device, refused)
        # The log line quotes mdadm's last stderr line, which
        # CalledProcessError does not show.
        said = stderr.strip().splitlines()
        detail = f": {log_safe(said[-1])}" if said else ""
        _log_failure(
            device,
            ("failed", str(e), detail),
            f"Error fetching RAID info for device {device}: {e}{detail}; reported as not read",
        )
        return _unreadable(device, READ_ERROR_FAILED)
    except ValueError as e:
        # A count that is no integer, or bytes that are no text.
        _log_failure(
            device,
            ("unparsable", type(e).__name__, str(e)),
            f"mdadm --detail {device} could not be parsed: {log_safe(str(e))}; reported as not read",
        )
        return _unreadable(device, READ_ERROR_UNPARSABLE)
    except Exception as e:
        _log_failure(
            device,
            (type(e).__name__, str(e)),
            f"Error fetching RAID info for device {device}: {e}; failing collection",
        )
        raise

def _parse_device_table(table_lines):
    """Parse the device table section from mdadm output."""
    devices = []

    for line in table_lines:
        line = line.strip()

        # Skip header lines and empty lines
        if not line or "Number" in line or "Major" in line:
            continue

        if line and line[0].isdigit():
            parts = line.split()
            if len(parts) >= 4:
                device_info = {
                    "number": int(parts[0]) if parts[0].isdigit() else None,
                    "major": int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else None,
                    "minor": int(parts[2]) if len(parts) > 2 and parts[2].isdigit() else None,
                    "raid_device": int(parts[3]) if len(parts) > 3 and parts[3].isdigit() else None,
                    "state": [],
                    "device": None
                }

                if len(parts) >= 5:
                    device_info["device"] = parts[-1]
                    device_info["state"] = parts[4:-1]

                devices.append(device_info)

    return devices

@debug('raid_storage_health')
def raid_storage_health():
    """
    Collect health info for all RAID devices managed by mdadm.
    Cached for 5 minutes, or until /proc/mdstat says something else of the
    arrays (_HEALTH_TTL), unless an array did not answer: a read that waited
    for it ends late in its tick, and the next tick reads every array again.
    A refusal answers at once, and each one asked again can mail root: while an
    array is refused, the list is cached for 60 seconds.
    """
    # Before the arrays are read: a change that comes meanwhile is one the next
    # tick sees.
    state = _mdstat_state()
    ttl = _kept[1] if state == _kept[0] else _CHANGED_TTL

    def read():
        # Never sent again once a later read of the arrays was asked for.
        _cache.forget("health")
        return _compute_raid_storage_health()

    def keep(data):
        if any(info.get("read_error") not in (None, READ_ERROR_REFUSED) for info in data):
            return False
        _kept[:] = [state, _HEALTH_TTL if _all_read[0] else _PARTIAL_TTL]
        return True

    return _cache.get_or_compute("health", ttl, read, store_if=keep)


def forget_kept_raid_health():
    """The collector is off in this tick: once it is on again the arrays are
    read, never answered with what they said before."""
    _cache.forget("health")


def _compute_raid_storage_health():
    # Devices first (a free /proc/mdstat read): hosts with no arrays -- the
    # common case -- pay zero subprocess spawns per tick. The old order spawned
    # `sudo mdadm --version` twice per tick before even looking for arrays,
    # duplicating the sudo probe the capability gate in collectors.py already
    # runs (raid_storage is gated on it).
    devices = list_raid_devices()
    _refused_arrays.clear()
    if not devices:
        log("No RAID devices found", 'debug')
        _forget_unlisted(devices)
        return []

    # Every array the server holds, or none (#329): the list is every array
    # the host has, and one left out of it is deleted, its incident resolved.
    # get_raid_info is None only for an array that is not this host's to read
    # (no device node, sudo refused the read) and that was never listed.
    infos = _read_all(devices)
    data = [info for info in infos if info is not None]
    _all_read[0] = all(info is not None and "read_error" not in info for info in infos)
    if _refused_arrays and not data:
        # Each refusal was logged above (at error once, then debug).
        log("sudo refused mdadm --detail and no array was read; failing collection", 'debug')
        raise PermissionError("sudo refused mdadm --detail and no array was read")
    if any("read_error" in info for info in data):
        # While an array of the host is not read, one left out may be one an
        # earlier process read: it is listed as not read too, and from then on
        # (_listed_arrays), since the server holds it.
        _listed_arrays.update(devices)
        data = [
            info
            or {
                "device": device.split('/')[-1],
                "read_error": (
                    READ_ERROR_REFUSED if device in _refused_arrays else READ_ERROR_FAILED
                ),
            }
            for device, info in zip(devices, infos)
        ]
    read = [info for info in data if "read_error" not in info]
    if read:
        # Last, and only once an array was read: while sudo gives no answer
        # this command would hold the tick for its own timeout too.
        mdadm_version = get_mdadm_version()
        for raid_info in read:
            raid_info["mdadm_version"] = mdadm_version
    _forget_unlisted(devices)
    return data


def _read_all(devices):
    """get_raid_info of each device, in order, read side by side: an array
    that does not answer does not hold back the others, and all of them
    together hold the tick _ALL_READS_BUDGET at most, the ones that waited
    longest first. An exception of one of them is raised once all have
    ended."""
    if len(devices) == 1:
        return [get_raid_info(devices[0])]
    order = sorted(devices, key=lambda device: -_waited.get(device, 0))
    deadline = time.monotonic() + _ALL_READS_BUDGET
    with ThreadPoolExecutor(
        min(len(devices), _MAX_READERS),
        "mdadm-detail",
        # Their error lines reach this collector's telemetry.
        initializer=adopt_log_capture,
        initargs=(current_log_capture(),),
    ) as readers:
        reads = readers.map(lambda device: get_raid_info(device, deadline), order)
        infos = dict(zip(order, reads))
    return [infos[device] for device in devices]


def _forget_unlisted(devices):
    """After a collection that ships, forget the arrays /proc/mdstat no
    longer lists: the list shipped no longer names them, so the server
    deletes them, and a new array reusing a name starts afresh. Never after
    a failed collection (null), when the server still holds them."""
    _listed_arrays.intersection_update(devices)
    for known in (_last_failure, _waited, _refusals):
        for device in set(known) - set(devices):
            del known[device]
