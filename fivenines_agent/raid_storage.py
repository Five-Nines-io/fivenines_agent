import os
import re
import subprocess

from fivenines_agent.cache import TTLCache
from fivenines_agent.debug import debug, log
from fivenines_agent.scrub import log_safe
from fivenines_agent.subprocess_utils import get_clean_env, run_privileged
from fivenines_agent.sudo_refusals import refusal_line


_cache = TTLCache()

# Data-path subprocess timeout, matching smart_storage.py. `mdadm --detail`
# against an array with a dying member can block in uninterruptible I/O --
# exactly the state this collector exists to report -- and an unbounded call
# on the single-threaded collection loop would stall it into the systemd
# watchdog (90s) and a restart loop.
_DATA_SUBPROCESS_TIMEOUT = 30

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


# The arrays this process has read, while /proc/mdstat keeps listing them:
# the server holds them, so one of them is never left out later (a sudoers
# rule removed, an sssd backend answering "a password is required" while it
# is down, a node udev is recreating): that read fails the collection
# instead. An array mdstat no longer lists is forgotten (the list no longer
# names it either), so a new array reusing its name starts afresh. An agent
# restarted meanwhile has forgotten them all (known limit).
_read_arrays: set = set()
# The arrays sudo refused to read in this collection: when sudo refused one
# and none was read, the collection fails rather than ship [] (sudo
# refusing everything is a policy backend down as often as no rule).
_refused_arrays: set = set()


def _has_node(device):
    """Whether the array has a /dev node; any error but its absence raises."""
    try:
        os.stat(device)
    except FileNotFoundError:
        return False
    return True


def get_raid_info(device):
    """Get comprehensive RAID device information using mdadm.

    None, the array left out of the list as before #329, when it is not this
    host's to read: no /dev node (a container sees the host's /proc/mdstat,
    not its devices), or sudo refused `mdadm --detail` on it (it never ran:
    no sudoers rule names this array, e.g. one created after --with-sudoers
    wrote exact entries under sudo-rs); the others keep reporting. Raises
    instead for an array this process has read (`_read_arrays`: the server
    holds it, and would delete it), and on any other failure (#329): see the
    except clause below."""
    if not _has_node(device):
        if device in _read_arrays:
            _log_failure(
                device,
                ("no node",),
                f"{device} was read but has no device node now; failing collection",
            )
            raise FileNotFoundError(device)
        log(f"{device} is listed by /proc/mdstat but has no device node: not read", 'debug')
        return None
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
            timeout=_DATA_SUBPROCESS_TIMEOUT,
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
        _read_arrays.add(device)
        return raid_info

    except subprocess.TimeoutExpired:
        _log_failure(
            device, ("timeout",), f"mdadm --detail timed out for {device}; failing collection"
        )
        raise
    except Exception as e:
        stderr = getattr(e, "stderr", None) or ""
        if isinstance(e, subprocess.CalledProcessError):
            refused = refusal_line(e.returncode, stderr)
            if refused is not None:
                outcome = (
                    "failing collection: it was read before"
                    if device in _read_arrays
                    else "not monitored"
                )
                _log_failure(
                    device,
                    ("refused", refused),
                    f"sudo refused mdadm --detail {device} ({log_safe(refused)}):"
                    f" {outcome}; re-run the installer with --with-sudoers to write"
                    " a rule for it",
                )
                if device in _read_arrays:
                    raise
                _refused_arrays.add(device)
                return None
        # An array whose read fails -- a timeout (a member disk in
        # uninterruptible I/O, the state this collector exists to report),
        # mdadm (run by sudo) exiting non-zero, a count that does not
        # parse -- fails the WHOLE collection rather than be left out of
        # an otherwise-healthy list (#329): the server reads a list as every
        # array the host has, so the array left out would be deleted and its
        # raid_status incident resolved, exactly when its data matters (and
        # with every array's read failing, [] deleted them all). The raise
        # propagates out of the cache compute (nothing is cached) and
        # surfaces as a collection failure (null payload), which the server
        # reads as "keep every array"; the next tick retries. Same honesty
        # contract as docker's COLLECT_DEADLINE. The log line quotes mdadm's
        # last stderr line, which CalledProcessError does not show.
        said = stderr.strip().splitlines()
        detail = f": {log_safe(said[-1])}" if said else ""
        _log_failure(
            device,
            (type(e).__name__, str(e), detail),
            f"Error fetching RAID info for device {device}: {e}{detail}; failing collection",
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
    Cached for 60 seconds.
    """
    return _cache.get_or_compute("health", 60, _compute_raid_storage_health)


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

    mdadm_version = get_mdadm_version()

    # Every array or none (#329): get_raid_info raises when a read fails, and
    # is None only for an array that is not this host's to read (no device
    # node, sudo refused the read) and that this process never read.
    data = [info for info in map(get_raid_info, devices) if info is not None]
    if not data and _refused_arrays:
        # Each refusal was logged above (at error once, then debug).
        log("sudo refused mdadm --detail and no array was read; failing collection", 'debug')
        raise PermissionError("sudo refused every mdadm --detail")
    for raid_info in data:
        raid_info["mdadm_version"] = mdadm_version
    _forget_unlisted(devices)
    return data


def _forget_unlisted(devices):
    """After a collection that ships, forget the arrays /proc/mdstat no
    longer lists: the list shipped no longer names them, so the server
    deletes them, and a new array reusing a name starts afresh. Never after
    a failed collection (null), when the server still holds them."""
    _read_arrays.intersection_update(devices)
    for device in set(_last_failure) - set(devices):
        del _last_failure[device]
