import json
import os
import re
import shutil
import subprocess
import time
from typing import NamedTuple, Optional

from fivenines_agent import sudo_refusals
from fivenines_agent.cache import TTLCache
from fivenines_agent.debug import debug, log
from fivenines_agent.scrub import log_safe
from fivenines_agent.subprocess_utils import get_clean_env, run_privileged


_cache = TTLCache()

# Cap data-collection smartctl/nvme calls so a slow or hanging drive cannot
# block the single-threaded collection loop indefinitely and starve the systemd
# watchdog. (A drive truly wedged in uninterruptible D-state I/O can still delay
# the post-timeout reap -- that is a kernel-level limit no userspace timeout
# fully escapes.) 30s matches the heaviest data collector (packages.py) and is
# generous for slow-but-healthy drives.
_DATA_SUBPROCESS_TIMEOUT = 30

# Every disk behind a MegaRAID controller (#376) is read through that
# controller, one disk after another: through /dev/bus/<host> with its -d
# option, and, for a disk the controller passes through or a virtual disk, as
# a /dev/sdX on the same SCSI host (_begin_pass). A read through a controller
# that times out ends the reads through every controller for the rest of the
# collection (the identification pass, and the health pass after it in the
# same tick, which reads only the disks identification just read), so
# controllers that stop answering (a firmware fault, an online controller
# reset) cost one 30s + 2s read per pass, not one per disk or per controller
# (24 disks: far past WatchdogSec=90). What follows depends on whether the
# controller answered another read in that pass: if not, it is taken for
# stalled and no disk behind it is read for CONTROLLER_STALL_BACKOFF seconds
# (_stalled_controllers, by node); if it did, only that disk is taken for
# slow (a dying drive in error recovery) and is not read for as long
# (_slow_disks), so it never hides the others. A disk whose last read timed
# out is read after the others, the one that timed out longest ago first
# (_timed_out, the monotonic time of its last timeout), so neither a slow
# first disk nor two slow disks can keep a disk behind the same controller
# unread. Disks off any MegaRAID controller are read as before #376.
CONTROLLER_STALL_BACKOFF = 120
_stalled_controllers: dict[str, float] = {}
_slow_disks: dict["StorageDevice", float] = {}
_timed_out: dict["StorageDevice", float] = {}

# The pass under way: the controller node each disk is read through, the
# controllers that answered a read, the disks behind one that answered,
# whether a read through a controller timed out, and the same from the
# identification pass of this tick when this is its health pass (_earlier).
# Reset by _begin_pass.
_pass_controllers: dict["StorageDevice", str] = {}
_pass_answered: set[str] = set()
_pass_read: set["StorageDevice"] = set()
_pass_timed_out: list[bool] = [False]
_pass_earlier: dict = {"timed_out": False, "read": set()}

# The agent reads identification, then health, back to back in the same tick
# (collectors.py). What an identification pass that ran saw is handed to the
# health pass that follows it, which takes it whatever it holds; a cached
# identification hands nothing.
_tick_carry: dict = {"timed_out": False, "read": set()}

# What each disk's read in the pass printed about its identity, by
# StorageDevice (see _one_entry_per_disk): its serial number and its world
# wide name. Filled by get_storage_info and get_storage_identification.
_identities: dict["StorageDevice", set] = {}

# SMART attributes where normalized VALUE (0-100%) is more meaningful than RAW_VALUE
# These typically represent wear/life percentages
SMART_LIFE_ATTRIBUTES = {'177', '202', '231', '232', '233'}

# Vendor-specific life attribute mapping
# Maps (pattern_type, pattern) -> attribute_id
# pattern_type: 'model_family' or 'device_model'
# The attribute's normalized VALUE (0-100) represents life remaining
VENDOR_LIFE_ATTRIBUTE_MAP = [
    # Samsung SSDs - use attribute 177 (Wear_Leveling_Count)
    ('model_family', 'Samsung', '177'),
    ('device_model', 'Samsung', '177'),
    # Intel SSDs - use attribute 233 (Media_Wearout_Indicator)
    ('model_family', 'Intel', '233'),
    ('device_model', 'Intel', '233'),
    # Crucial/Micron SSDs - use attribute 202 (Percent_Lifetime_Remain)
    ('model_family', 'Crucial', '202'),
    ('device_model', 'Crucial', '202'),
    ('model_family', 'Micron', '202'),
    ('device_model', 'Micron', '202'),
    # No SanDisk entry: its 232 is spare blocks (Perc_Avail_Resrvd_Space /
    # Available_Reservd_Space, see NOT_WEAR_ATTRIBUTE_NAMES), never wear
    # Western Digital SSDs - use attribute 231
    ('model_family', 'Western Digital', '231'),
    ('device_model', 'WD', '231'),
    ('device_model', 'WDC', '231'),
    # Kingston SSDs - use attribute 231
    ('model_family', 'Kingston', '231'),
    ('device_model', 'Kingston', '231'),
    # Toshiba/Kioxia SSDs - use attribute 233
    ('model_family', 'Toshiba', '233'),
    ('device_model', 'Toshiba', '233'),
    ('model_family', 'KIOXIA', '233'),
    ('device_model', 'KIOXIA', '233'),
    # SK Hynix SSDs - use attribute 231
    ('model_family', 'SK hynix', '231'),
    ('device_model', 'SK hynix', '231'),
    ('device_model', 'HFS', '231'),  # SK Hynix model prefix
    # ADATA SSDs - use attribute 231
    ('model_family', 'ADATA', '231'),
    ('device_model', 'ADATA', '231'),
    # Transcend SSDs - use attribute 177
    ('model_family', 'Transcend', '177'),
    ('device_model', 'Transcend', '177'),
    # PNY SSDs - use attribute 231
    ('model_family', 'PNY', '231'),
    ('device_model', 'PNY', '231'),
    # Seagate SSDs - use attribute 231
    ('model_family', 'Seagate', '231'),
    ('device_model', 'Seagate', '231'),
    # Corsair SSDs - use attribute 231
    ('model_family', 'Corsair', '231'),
    ('device_model', 'Corsair', '231'),
    # Plextor SSDs - use attribute 177
    ('model_family', 'Plextor', '177'),
    ('device_model', 'Plextor', '177'),
    # OCZ SSDs - use attribute 233
    ('model_family', 'OCZ', '233'),
    ('device_model', 'OCZ', '233'),
    # Lite-On SSDs - use attribute 177
    ('model_family', 'LITE-ON', '177'),
    ('device_model', 'LITE-ON', '177'),
    # Team Group SSDs - use attribute 231
    ('model_family', 'Team', '231'),
    ('device_model', 'Team', '231'),
    # Patriot SSDs - use attribute 231
    ('model_family', 'Patriot', '231'),
    ('device_model', 'Patriot', '231'),
]

# Fallback priority order for unknown SSDs
# Check these attributes in order, use first one with valid value
LIFE_ATTRIBUTE_FALLBACK_ORDER = ['231', '232', '233', '177', '202']

# What smartctl prints on one health read (#230). -i adds the INFORMATION
# section (Model Family / Device Model / Rotation Rate): without it the vendor
# wear attribute above and the spinning-disk check had nothing to read, so the
# fallback order always decided. -l ssd adds ATA Device Statistics page 7, the
# drive's own "Percentage Used Endurance Indicator". Both ride the same spawn;
# -l ssd exists since smartmontools 5.42 (2011), is ignored for NVMe, and a
# drive without the page prints no value row. On a SCSI (SAS) drive -l ssd
# prints the Solid State Media log page's endurance figure instead (#253).
HEALTH_SMARTCTL_ARGS = ['-i', '-A', '-H', '-l', 'ssd']

# A SCSI (SAS) drive's read (server #3010, agent #253). smartctl prints it under
# the same "READ SMART DATA SECTION" header as ATA, but in its own words
# (smartmontools scsiprint.cpp, the same from 6.2 to 7.5):
# - the verdict: scsiGetSmartData writes "SMART Health Status: OK", or the
#   informational exception the drive raised, "SMART Health Status: <text>
#   [asc=.., ascq=..]" (7.4: "Failure prediction threshold exceeded", "Media
#   impending failure endurance limit met", "Warning - specified temperature
#   exceeded"...; up to 7.3 the same in capitals). smartctl counts every such
#   exception as failing (smart_status.passed false, exit status bit 3), but
#   only asc 0x5D is the drive predicting its own failure: OK ships as ATA's
#   PASSED, asc 0x5D as FAILED, the one alert word (the server alerts on
#   FAILED only). asc 0x5D ascq 0xFF is the IE mode page TEST bit ("(false)":
#   the operator asked for a test exception), and every other asc (0x0B
#   warnings: a temperature limit, a failed background self-test, an
#   enclosure degraded...; any asc a later smartctl adds) ships as WARNING,
#   never as the drive's text: the server maps any verdict containing FAIL to
#   FAILED, so "Enclosure services failure" verbatim would alert. Any other
#   value (an empty or cut line) is no verdict;
# - the temperature: "Current Drive Temperature:     <N> C" (under -H, or
#   under -A when the drive has the Temperature log page; "<not available>"
#   when the drive reports none). A device with
#   neither page (a VMware, Hyper-V or QEMU virtual disk, a SAN LUN, a USB
#   bridge read as SCSI) prints "0 C" from 6.5 on, scsiCheckIE's default
#   (before 6.5 the line was left out): 0 is no reading, never shipped;
# - an SSD's wear: scsiPrintSSMedia writes "Percentage used endurance
#   indicator: <N>%" (smartmontools 6.3 on; 6.2 wrote "SS Media used
#   endurance indicator: <N>%"), the SCSI equivalent of NVMe Percentage Used
#   and ATA Device Statistics page 7: same meaning and scale, it passes 100.
SCSI_HEALTH_STATUS = "SMART Health Status"
SCSI_HEALTH_OK = "OK"
SCSI_HEALTH_EXCEPTION = re.compile(r".+ \[asc=([0-9a-f]+), ascq=([0-9a-f]+)\]")
SCSI_ASC_IMPENDING_FAILURE = 0x5D
SCSI_ASCQ_TEST = 0xFF
SCSI_HEALTH_WARNING = "WARNING"
SCSI_TEMPERATURE = "Current Drive Temperature"
SCSI_ENDURANCE = frozenset({
    "Percentage used endurance indicator",
    "SS Media used endurance indicator",
})
# INFORMATION section keys only scsiGetDriveInfo prints (ataprint.cpp and
# nvmeprint.cpp print none of them): a SAS drive whose read carries none of
# the three lines above (no informational exceptions page, no temperature)
# is still tagged scsi.
SCSI_INFORMATION_KEYS = frozenset({"Vendor", "Product", "Transport protocol"})

# Names smartctl's drive database gives the life ids above (177/202/231/232/
# 233) on drives where that id measures something else (#230): an attribute
# smartctl names one of these is never read as wear. 232 is a wear figure on
# no drive in the database, and its generic name is Available_Reservd_Space
# (spare blocks, still ~100 on a worn-out SSD), yet it came second in the
# fallback order: an Intel or Toshiba SSD at 1% or 72% life read 99-100%.
# A name outside this set still counts, so a drive smartctl does not know
# (generic names, e.g. 231 Temperature_Celsius on an older smartctl) reads as
# before. Source: smartmontools drivedb.h.
NOT_WEAR_ATTRIBUTE_NAMES = frozenset({
    # 177
    'Endurance_Limit_Met', 'Read_Retry_Cnt', 'Wear_Range_Delta',
    # 202
    'Error_Bits_Flash_Tot_Ct', 'Exception_Mode_Status',
    'Total_Read_Bits_Corr_Ct',
    # 231
    'Controller_Temperature',
    # 232
    'Available_Reservd_Space', 'Firmware_Version_Info', 'Lifetime_Writes',
    'Perc_Avail_Resrvd_Space', 'Read_Fail_Count', 'Read_Failure_Blk_Ct',
    'Spares_Remaining_Perc', 'Total_Number_of_Reads', 'Total_Read_Cnt',
    # 233
    'ECC_Fail_Record', 'Flash_Writes_32MiB', 'Flash_Writes_GiB',
    'Lifetime_Nand_Writes', 'Lifetime_Wts_To_Flsh_GB', 'NAND_GB_Written_TLC',
    'NAND_GiB_Written', 'NAND_Writes_1GiB', 'Number_Of_Write_Ct',
    'SandForce_Internal', 'Total_LBAs_Written', 'Total_NAND_Writes_GiB',
})

# Standard SMART attribute names by ID
SMART_ATTRIBUTE_NAMES = {
    '1': 'raw_read_error_rate',
    '2': 'throughput_performance',
    '3': 'spin_up_time',
    '4': 'start_stop_count',
    '5': 'reallocated_sector_ct',
    '6': 'seek_error_rate',
    '7': 'seek_time_performance',
    '8': 'power_on_hours',
    '9': 'spin_retry_count',
    '10': 'calibration_retry_count',
    '11': 'recalibration_retries',
    '12': 'power_cycle_count',
    '13': 'soft_read_error_rate',
    '177': 'wear_leveling_count',
    '183': 'runtime_bad_block',
    '184': 'end_to_end_error',
    '187': 'reported_uncorrectable_errors',
    '188': 'command_timeout',
    '189': 'high_fly_writes',
    '190': 'airflow_temperature_celsius',
    '191': 'g_sense_error_rate',
    '192': 'power_off_retract_count',
    '193': 'load_cycle_count',
    '194': 'temperature_celsius',
    '195': 'hardware_ecc_recovered',
    '196': 'reallocated_event_count',
    '197': 'current_pending_sector',
    '198': 'offline_uncorrectable',
    '199': 'udma_crc_error_count',
    '200': 'multi_zone_error_rate',
    '201': 'soft_read_error_rate',
    '202': 'data_address_mark_errors',
    '203': 'run_out_cancel',
    '204': 'soft_ecc_correction',
    '205': 'thermal_asperity_rate',
    '206': 'flying_height',
    '207': 'spin_high_current',
    '208': 'spin_buzz',
    '209': 'offline_seek_performance',
    '211': 'vibration_during_write',
    '212': 'shock_during_write',
    '220': 'disk_shift',
    '221': 'g_sense_error_rate',
    '222': 'loaded_hours',
    '223': 'load_retry_count',
    '224': 'load_friction',
    '225': 'load_cycle_count',
    '226': 'load_in_time',
    '227': 'torque_amplification_count',
    '228': 'power_off_retract_cycle',
    '230': 'gmr_head_amplitude',
    '231': 'life_left',
    '232': 'endurance_remaining',
    '233': 'media_wearout_indicator',
    '234': 'average_erase_count',
    '235': 'good_block_count',
    '240': 'head_flying_hours',
    '241': 'total_lbas_written',
    '242': 'total_lbas_read',
    '250': 'read_error_retry_rate',
    '251': 'minimum_spares_remaining',
    '252': 'newly_added_bad_flash_block',
    '254': 'free_fall_protection'
}

def get_life_attribute_for_drive(model_family, device_model):
    """
    Determine which SMART attribute to use for life remaining based on drive vendor.
    Returns the attribute ID string (e.g., '177') or None if unknown.
    """
    # Try vendor-specific mapping first
    for field_type, pattern, attr_id in VENDOR_LIFE_ATTRIBUTE_MAP:
        value = model_family if field_type == 'model_family' else device_model
        if value and pattern.lower() in value.lower():
            return attr_id
    return None


def calculate_percentage_used(
    results, model_family=None, device_model=None, endurance_used=None,
    attribute_names=None,
):
    """
    Calculate unified percentage_used for a drive.

    For NVMe: uses percent_used verbatim
    For SAS SSD: the Solid State Media endurance indicator (endurance_used)
    For SATA SSD: the drive's Device Statistics endurance indicator
    (endurance_used) when it reports one, else 100 - the normalized VALUE of
    the vendor-specific attribute or of the fallback order, skipping any
    attribute smartctl names as something other than wear (attribute_names:
    id -> smartctl's ATTRIBUTE_NAME)
    For HDD: returns None (not applicable)

    Returns the percentage used or None if not available. Like NVMe's, the
    endurance indicator is shipped as read and passes 100 on a drive past its
    rated endurance; an attribute-derived value stays within 0-100.
    """
    device_type = results.get('device_type')

    # NVMe drives: use standardized percent_used
    if device_type == 'nvme':
        percent_used = results.get('percent_used')
        if percent_used is not None:
            return percent_used
        return None

    # HDD detection: smartctl prints "<N> rpm" for a spinning disk ("Solid
    # State Device" for an SSD, "Unknown (0x....)" for a reserved value, which
    # some SSDs and USB bridges report: not proof of a spinning disk)
    if 'rpm' in results.get('rotation_rate', ''):
        return None

    # ATA Device Statistics page 7, or a SAS SSD's Solid State Media page: the
    # drive's own wear figure, standardized (ACS-3, SBC-3) with the meaning
    # and scale of NVMe Percentage Used, so it needs no vendor table and wins
    # over every attribute heuristic.
    if endurance_used is not None:
        return endurance_used

    # SATA SSD: try vendor-specific attribute first, then the fallback order
    attribute_names = attribute_names or {}
    candidates = list(LIFE_ATTRIBUTE_FALLBACK_ORDER)
    life_attr_id = get_life_attribute_for_drive(model_family, device_model)
    if life_attr_id:
        candidates.insert(0, life_attr_id)
    for attr_id in candidates:
        if attribute_names.get(attr_id) in NOT_WEAR_ATTRIBUTE_NAMES:
            continue
        attr_name = SMART_ATTRIBUTE_NAMES.get(attr_id, f"smart_attr_{attr_id}")
        value = results.get(f"{attr_name}_pct")
        if value is not None:
            return max(0, min(100, 100 - value))

    return None


STORAGE_IDENTIFICATION_ATTRIBUTES = {
    "Model Number": "model_family",
    "Model Family": "model_family",
    "Device Model": "device_model",
    "Serial Number": "serial_number",
    "Firmware Version": "firmware_version",
    "User Capacity": "total_capacity",
    "Total NVM Capacity": "total_capacity",
    "Sector Size": "sector_size",
    "Rotation Rate": "rotation_rate"
}

# Standard NVMe attribute names, values are not used are there for reference
NVME_ATTRIBUTE_NAMES = {
    'Temperature': 'temperature',
    'Available Spare': 'avail_spare',
    'Available Spare Threshold': 'spare_thresh',
    'Percentage Used': 'percent_used',
    'Data Units Read': 'data_units_read',
    'Data Units Written': 'data_units_written',
    'Host Read Commands': 'host_read_commands',
    'Host Write Commands': 'host_write_commands',
    'Controller Busy Time': 'controller_busy_time',
    'Power Cycles': 'power_cycles',
    'Power On Hours': 'power_on_hours',
    'Unsafe Shutdowns': 'unsafe_shutdowns',
    'Media Errors': 'media_errors',
    'Error Information Log Entries': 'num_err_log_entries',
    'Warning Composite Temperature Time': 'warning_temp_time',
    'Critical Composite Temperature Time': 'critical_comp_time'
}

# The NVMe controllers `smartctl --scan` lists (it looks for /dev/nvme[0-9] and
# /dev/nvme[1-9][0-9]): the only devices nvme-cli is given, and the shape the
# --with-sudoers rule allows. A USB enclosure is /dev/sdX even when smartctl
# reads its drive as NVMe through the bridge: nvme-cli cannot reach it, and sudo
# would refuse the argv, which on Debian and Ubuntu mails root every collection.
_NVME_CONTROLLER = re.compile(r"/dev/nvme(?:[0-9]|[1-9][0-9])")


def _sudo_probe(args, timeout=5):
    """Run `sudo -n <args>` and return its stdout, or None.

    Returns None when the command is not installed, could not run, exited
    non-zero, timed out, or raised -- i.e. the tool is not usable via
    passwordless sudo. Centralizes the one `sudo -n` probe shape shared by the
    *_available() gates and the get_*_version() fetchers, so the invocation,
    timeout, and env handling cannot drift between them. Uses sudo -n
    (non-interactive) to detect whether sudoers is configured without ever
    prompting for a password.

    It runs every tick (`nvme version`, on any host with an NVMe drive), so it
    goes through sudo_refusals.run_checked: a command not installed never
    reaches sudo (which authenticates BEFORE it reports "command not found"),
    one sudoers does not list is never run, and a refusal is not repeated
    until the sudo policy changes. On Debian/Ubuntu each refusal mails root.
    """
    if shutil.which(args[0]) is None:
        log(f"{args[0]} not found in PATH", 'debug')
        return None
    try:
        result, refusal = sudo_refusals.run_checked(args, timeout=timeout)
        if refusal is not None:
            log(refusal, 'debug')
            return None
        if result.returncode != 0:
            return None
        return result.stdout.decode("utf-8", errors="replace")
    except subprocess.TimeoutExpired:
        log(f"sudo -n {args[0]} probe timed out", 'error')
        return None
    except Exception as e:
        log(f"sudo -n {args[0]} probe failed: {e}", 'debug')
        return None

def nvme_cli_available():
    """Whether nvme-cli is installed and runnable via passwordless sudo."""
    return _sudo_probe(["nvme", "version"]) is not None

def is_partition(device):
    """Check if a device is a partition."""
    # NVMe partitions end with 'p' followed by numbers
    if device.startswith('/dev/nvme') and 'p' in device:
        return True
    # SATA/SCSI partitions end with numbers
    if device.startswith('/dev/sd') and device[-1].isdigit():
        return True
    return False


# A disk behind a MegaRAID controller (#376: LSI / Broadcom MegaRAID, Dell
# PERC, many Supermicro and Lenovo servers). `smartctl --scan` lists each one
# on its controller's node, named only by the -d option smartctl needs to
# reach it (smartmontools os_linux.cpp get_dev_megasas, the same from 6.x to
# 7.5: "/dev/bus/<host> -d megaraid,<device id>"), and smartctl cannot find it
# without that option. Read through /dev/bus/<host>, smartctl opens only the
# controller's ioctl node, never a block device (which an open O_RDWR makes
# the kernel rescan for partitions, smartmontools ticket #1304). Such a disk
# is named bus<host>-megaraid<device id>, which names the command an
# administrator runs to read it (smartctl -d megaraid,8 /dev/bus/0) and stays
# unique across controllers. smartctl prints both numbers with %d: a leading
# zero, or more digits than a u16 device id or a SCSI host number has, is not
# one of its lines.
_MEGARAID_TYPE = re.compile(r"megaraid,(0|[1-9][0-9]{0,4})")
_MEGARAID_BUS = re.compile(r"/dev/bus/(0|[1-9][0-9]{0,9})")

# The names the server keeps for a disk (its IoDeviceFilter::NAME_FORMAT,
# `\A[\w.:+-]{1,64}\z`, ASCII): the key of the Disk health table, the
# `device` label of the disk_temperature and disk_health_percentage series,
# and the threshold device picker, which refuses any other name.
_DISK_NAME = re.compile(r"[A-Za-z0-9_.:+-]{1,64}")


class StorageDevice(NamedTuple):
    """A disk `smartctl --scan` lists.

    path is the node smartctl is given, name the entry's `device` (the
    server's key for the disk), and smartctl_type the -d option smartctl needs
    to reach it: None for every disk but one behind a MegaRAID controller.
    """

    path: str
    name: str
    smartctl_type: Optional[str] = None

    def smartctl_target(self):
        """The words naming this disk on a smartctl command line."""
        if self.smartctl_type is None:
            return [self.path]
        return ["-d", self.smartctl_type, self.path]


def plain_device(path):
    """A disk smartctl finds by its path alone, named after it (sda, nvme0)."""
    return StorageDevice(path, path.split('/')[-1])


def parse_scan_line(line):
    """The disk one `smartctl --scan` line names, or None.

    smartctl prints `<path> -d <type> # <info>, <protocol> device`. The -d
    option is kept for a MegaRAID disk only: for every other line plain
    --scan prints a type it has not checked (`-d scsi` for a SATA disk, whose
    SAT layer smartctl detects only when it opens the device), and passing it
    would read that disk as SCSI, without its attributes. Such a disk is read
    by its path alone, as before #376.

    A line naming no disk (blank, or a comment) is None. So is, with an error
    logged, a line that does not name a disk the agent can read and report: a
    first word that is not a /dev path, a MegaRAID line in another shape, a
    /dev/bus node without its MegaRAID option, or a name the server would not
    keep. Such a disk is left out, never reported as an entry with nothing in
    it, which is what every MegaRAID disk was before #376 (`0`).
    """
    words = line.split('#', 1)[0].split()
    if not words:
        return None
    path = words[0]
    smartctl_type = words[2] if words[1:2] == ['-d'] and len(words) > 2 else None
    megaraid = _MEGARAID_TYPE.fullmatch(smartctl_type or '')
    if 'megaraid' in (smartctl_type or '') or (path + '/').startswith('/dev/bus/'):
        bus = _MEGARAID_BUS.fullmatch(path)
        if not (megaraid and bus):
            log(f"smartctl --scan: skipped a controller line the agent cannot read: {log_safe(line)}", 'error')
            return None
        device = StorageDevice(
            path, f"bus{bus.group(1)}-megaraid{megaraid.group(1)}", smartctl_type
        )
    elif not path.startswith('/dev/'):
        log(f"smartctl --scan: skipped a line naming no device: {log_safe(line)}", 'error')
        return None
    elif is_partition(path):
        return None
    else:
        device = plain_device(path)
    if not _DISK_NAME.fullmatch(device.name):
        log(f"smartctl --scan: skipped a disk whose name the server would not keep: {log_safe(line)}", 'error')
        return None
    return device


# The SCSI host a block device is on, in the path its sysfs `device` link
# resolves to (/sys/devices/pci0000:00/.../host0/target0:2:0/0:2:0:0).
_SYSFS_SCSI_HOST = re.compile(r"/host(0|[1-9][0-9]{0,9})/")


def _scsi_host(path):
    """The SCSI host number of the disk at path (/dev/sdb), or None."""
    target = os.path.realpath(f"/sys/block/{path.rsplit('/', 1)[-1]}/device")
    match = _SYSFS_SCSI_HOST.search(target)
    return match.group(1) if match else None


def _controller(device):
    """The MegaRAID controller node device is read through, or None."""
    if device.smartctl_type is not None:
        return _pass_controllers.get(device, device.path)
    return _pass_controllers.get(device)


def _begin_pass(devices, earlier=None):
    """Start a pass over devices: the per-pass state reset (with what the
    identification pass of the same tick saw when this is its health pass),
    the controller each disk is read through, and the order to read them in
    (indexes into devices: the disks whose last read timed out last)."""
    _identities.clear()
    _pass_controllers.clear()
    _pass_answered.clear()
    _pass_read.clear()
    _pass_timed_out[0] = False
    earlier = earlier or {"timed_out": False, "read": set()}
    _pass_earlier["timed_out"] = earlier["timed_out"]
    _pass_earlier["read"] = set(earlier["read"])
    controllers = {d.path for d in devices if d.smartctl_type is not None}
    for device in devices:
        if device.smartctl_type is not None:
            _pass_controllers[device] = device.path
        elif controllers:
            host = _scsi_host(device.path)
            if host is not None and f"/dev/bus/{host}" in controllers:
                _pass_controllers[device] = f"/dev/bus/{host}"
    return sorted(
        range(len(devices)),
        key=lambda i: (devices[i] in _timed_out, _timed_out.get(devices[i], 0.0)),
    )


def _left_out(device):
    """Whether device is not read in this pass (see CONTROLLER_STALL_BACKOFF)."""
    controller = _controller(device)
    if controller is None:
        return False
    now = time.monotonic()
    if _pass_timed_out[0] or (
        _pass_earlier["timed_out"] and device not in _pass_earlier["read"]
    ):
        why = "a read through a MegaRAID controller timed out in this collection"
    elif now < _stalled_controllers.get(controller, 0):
        why = f"{controller} did not answer a recent read"
    elif now < _slow_disks.get(device, 0):
        why = "it did not answer a recent read"
    else:
        _stalled_controllers.pop(controller, None)
        _slow_disks.pop(device, None)
        return False
    log(f"smartctl: {device.name} not read: {why}", 'debug')
    return True


def _read_answered(device):
    """Note that smartctl answered a read of device."""
    controller = _controller(device)
    if controller is not None:
        _pass_answered.add(controller)
        _pass_read.add(device)
        _timed_out.pop(device, None)


def _read_failed(device, error):
    """Note a failed read of device (see CONTROLLER_STALL_BACKOFF)."""
    controller = _controller(device)
    if controller is None:
        return
    if not isinstance(error, subprocess.TimeoutExpired):
        # smartctl ran and answered, with an error (check=True).
        _read_answered(device)
        return
    now = time.monotonic()
    _timed_out[device] = now
    _pass_timed_out[0] = True
    until = now + CONTROLLER_STALL_BACKOFF
    if controller in _pass_answered:
        _slow_disks[device] = until
        log(
            f"smartctl: {device.name} did not answer in time while {controller}"
            f" answered other reads: it is not read for {CONTROLLER_STALL_BACKOFF}s",
            'error',
        )
    else:
        _stalled_controllers[controller] = until
        log(
            f"smartctl: {controller} did not answer in time: the disks behind it"
            f" are not read for {CONTROLLER_STALL_BACKOFF}s",
            'error',
        )


# The lines naming a drive's identity: its serial number (`Serial Number:`
# for ATA and NVMe, `Serial number:` for SCSI) and its world wide name (ATA's
# `LU WWN Device Id: 5 000c50 0a1b2c3d4`, SCSI's `Logical Unit id:
# 0x5000c500a1b2c3d4`: the same NAA name, which a SATA drive read through a
# SCSI translation layer reports in the SCSI words).
_SERIAL_KEYS = frozenset({"Serial Number", "Serial number"})
_WWN_KEYS = frozenset({"LU WWN Device Id", "Logical Unit id"})


def _note_identity(device, key, value):
    """Remember what a read of device printed about its identity."""
    value = value.strip()
    if not value:
        return
    if key in _SERIAL_KEYS:
        _identities.setdefault(device, set()).add(("serial", value))
    elif key in _WWN_KEYS:
        wwn = value.lower().replace(" ", "")
        _identities.setdefault(device, set()).add(("wwn", wwn.removeprefix("0x")))


def _read_pass(devices, read, earlier=None):
    """read(device) for each device, one entry per physical disk (see
    _one_entry_per_disk), in scan order."""
    entries = [None] * len(devices)
    for index in _begin_pass(devices, earlier):
        entries[index] = read(devices[index])
    return _one_entry_per_disk(devices, entries)


def _wwns(device):
    return {identity for identity in _identities.get(device, ()) if identity[0] == "wwn"}


def _same_disk(device, plain, behind):
    """The /dev/sdX that is the same disk as the MegaRAID device, or None.

    It must be on the same controller and have printed an identity that it
    alone printed there by its path, as device alone did behind the
    controller (a placeholder serial number two drives share proves
    nothing), and no world wide name that differs from device's.
    """
    matches = set()
    for identity in _identities.get(device, ()):
        key = (device.path, identity)
        if len(plain.get(key, ())) == 1 and behind.get(key) == 1:
            matches.add(plain[key][0])
    if len(matches) != 1:
        return None
    twin = matches.pop()
    if _wwns(device) and _wwns(twin) and not _wwns(device) & _wwns(twin):
        return None
    return twin


def _merge(entry, behind):
    """Add to entry what the read through the controller found that the read
    by path did not, and its verdict when it is a failure the other is not."""
    for name, value in behind.items():
        entry.setdefault(name, value)
    verdict = str(behind.get("smart_overall_health", ""))
    if "FAIL" in verdict.upper() and "FAIL" not in str(entry.get("smart_overall_health", "")).upper():
        entry["smart_overall_health"] = verdict


def _one_entry_per_disk(devices, entries):
    """The entries read for devices (in order, None where a read failed), one
    per physical disk.

    A disk the controller passes through to the system (JBOD, non-RAID, a
    controller in HBA mode) is listed twice by `smartctl --scan`: as
    /dev/sdX, and behind the controller as /dev/bus/<host> -d megaraid,<id>
    (smartd leaves the second out as "same identity"). The MegaRAID entry is
    left out when a disk on the same controller (same SCSI host), read by its
    path, is proven the same disk (_same_disk: its serial number or world wide
    name), so such a disk keeps the name it was reported under before #376
    and is not reported (and alerted on) twice. What only the read through the
    controller found is added to the disk's entry (_merge), a FAILED verdict
    included.
    """
    plain: dict = {}
    behind: dict = {}
    entry_of = {}
    for device, entry in zip(devices, entries):
        controller = _pass_controllers.get(device)
        if entry is None or controller is None:
            continue
        entry_of[device] = entry
        for identity in _identities.get(device, ()):
            key = (controller, identity)
            if device.smartctl_type is None:
                plain.setdefault(key, []).append(device)
            else:
                behind[key] = behind.get(key, 0) + 1
    kept = []
    for device, entry in zip(devices, entries):
        if entry is None:
            continue
        twin = _same_disk(device, plain, behind) if device.smartctl_type else None
        if twin is not None:
            _merge(entry_of[twin], entry)
            log(f"smartctl: {device.name} left out: the same disk as {twin.name}", 'debug')
            continue
        kept.append(entry)
    return kept


def list_storage_devices():
    """List the disks smartctl finds (StorageDevice, see parse_scan_line)."""
    devices = []
    try:
        result = run_privileged(
            ['sudo', '-n', 'smartctl', '--scan'],
            capture_output=True, timeout=_DATA_SUBPROCESS_TIMEOUT,
            env=get_clean_env()
        )
        lines = result.stdout.decode().splitlines()
        for line in lines:
            device = parse_scan_line(line)
            if device is not None:
                devices.append(device)
    except Exception as e:
        log(f"Error fetching storage devices: {e}", 'error')
        return []
    return devices

def is_nvme_device(device):
    """Check if a device is an NVMe device."""
    return device.startswith('/dev/nvme')

def get_nvme_enhanced_info(device):
    """Get additional NVMe-specific information using nvme-cli."""
    try:
        result = run_privileged(
            ["sudo", "-n", "nvme", "smart-log", device, "-o", "json"],
            capture_output=True, text=True, check=True,
            timeout=_DATA_SUBPROCESS_TIMEOUT,
            env=get_clean_env()
        )
        raw = json.loads(result.stdout)

        # Convert raw values to standardized format
        enhanced_info = {}
        for name, key in NVME_ATTRIBUTE_NAMES.items():
            if key in raw:
                value = raw[key]
                # Special handling for temperature (convert from Kelvin to Celsius)
                if key == 'temperature':
                    key = 'temperature_celsius'
                    value = round(value - 273.15, 1)
                enhanced_info[key] = value

        return enhanced_info
    except Exception as e:
        log(f"Error fetching NVMe enhanced info for device: {device}: {e}", 'error')
        return {}

def get_storage_info(device, nvme_available=lambda: False):
    """Get a disk's health (device: a StorageDevice) using smartctl and
    optionally nvme-cli.

    nvme_available is a zero-arg callable, memoized once per collection tick by
    the caller. It is consulted only for devices whose parsed SMART output is
    NVMe, so a host with no NVMe device never shells out to `nvme version` and a
    multi-NVMe host probes exactly once per tick.

    One smartctl call (HEALTH_SMARTCTL_ARGS) reads the identity, the attribute
    table, the verdict and the Device Statistics endurance indicator. The
    identity and the endurance indicator only feed percentage_used: the entry
    ships the same keys as before #230 (smart_storage_identification carries
    the identity).

    A SCSI (SAS) drive's read (see SCSI_HEALTH_STATUS) ships the same keys as
    an ATA drive's: smart_overall_health (PASSED, FAILED or WARNING),
    temperature_celsius and percentage_used, with device_type "scsi"
    (smartctl's own name for it) where it read "ata" before.

    A disk behind a MegaRAID controller (#376) is read with its -d option and
    reported under its own name (see parse_scan_line). smartctl reads it as
    the drive it is: a SAS drive in its SCSI words, a SATA drive through its
    SAT layer (smartmontools linux_megaraid_device::autodetect_open), so the
    rules above apply to it unchanged.
    """
    if _left_out(device):
        return None
    try:
        results = {
            "device": device.name
        }
        proc_result = run_privileged(
            ['sudo', '-n', 'smartctl', *HEALTH_SMARTCTL_ARGS, *device.smartctl_target()],
            capture_output=True, text=True,
            timeout=_DATA_SUBPROCESS_TIMEOUT,
            env=get_clean_env()
        )
        _read_answered(device)
        storage_stats = proc_result.stdout.splitlines()

        identity = {}
        attribute_names = {}
        endurance_used = None
        scsi = False
        # Skip header lines until we find the SMART data section
        found_section = False
        current_section = None
        for stats in storage_stats:
            if "=== START OF INFORMATION SECTION ===" in stats:
                current_section = "info"
                continue
            elif "=== START OF SMART DATA SECTION ===" in stats:
                found_section = True
                current_section = "nvme"
                results["device_type"] = "nvme"
                continue
            elif "=== START OF READ SMART DATA SECTION ===" in stats:
                found_section = True
                current_section = "ata"
                results["device_type"] = "ata"
                continue
            if current_section == "info":
                key, sep, value = stats.partition(":")
                key = key.strip()
                _note_identity(device, key, value)
                if sep and key in STORAGE_IDENTIFICATION_ATTRIBUTES:
                    identity[STORAGE_IDENTIFICATION_ATTRIBUTES[key]] = value.strip()
                elif sep and key in SCSI_INFORMATION_KEYS:
                    scsi = True
                continue
            if not found_section:
                continue

            if stats.rfind(":") == -1:
                if current_section == "ata" and stats.strip():
                    try:
                        parts = stats.split()
                        if parts[0] in ("0x07", "7") and parts[1:2] == ["0x008"] and len(parts) > 3:
                            # Device Statistics page 7 (-l ssd): `0x07  0x008
                            # 1  104  ---  Percentage Used Endurance Indicator`,
                            # '-' in the value column when the drive flags it
                            # invalid. smartctl < 6.4 prints the page in
                            # decimal and marks a normalized value with a '~'
                            # suffix (`  7  0x008  1  28~ Percentage ...`).
                            endurance_used = safe_int_conversion(parts[3])
                        elif parts[0].isdigit() and len(parts) >= 10 and parts[2].startswith("0x"):
                            # ATA SMART attributes table row: a decimal id,
                            # then the name and the hex FLAG column. Neither
                            # the table header (ID#) nor a Device Statistics
                            # row is one, including smartctl < 6.4's decimal
                            # page title (`  7  =====  =  ...  (rev 1) ==`).
                            attr_id = parts[0]
                            # Use standardized attribute name if available
                            attr_name = SMART_ATTRIBUTE_NAMES.get(attr_id, f"smart_attr_{attr_id}")
                            results[attr_name] = safe_int_conversion(parts[9])
                            # For wear/life attributes, also capture the normalized VALUE (0-100%)
                            # and the name smartctl gives the attribute on this drive
                            if attr_id in SMART_LIFE_ATTRIBUTES:
                                results[f"{attr_name}_pct"] = safe_int_conversion(parts[3])
                                attribute_names[attr_id] = parts[1]
                    except Exception as e:
                        log(f"Error parsing ATA attribute: {e}", 'error')
                continue

            parts = stats.split(':', 1)

            key = parts[0].strip()
            value = parts[1].strip()

            if key in STORAGE_IDENTIFICATION_ATTRIBUTES:
                results[STORAGE_IDENTIFICATION_ATTRIBUTES[key]] = value
            elif key == "SMART overall-health self-assessment test result":
                results["smart_overall_health"] = value
            elif key == "Critical Warning":
                results["critical_warning"] = safe_int_conversion(value, 16)
            elif key == SCSI_HEALTH_STATUS:
                scsi = True
                exception = SCSI_HEALTH_EXCEPTION.fullmatch(value)
                if value == SCSI_HEALTH_OK:
                    results["smart_overall_health"] = "PASSED"
                elif exception:
                    results["smart_overall_health"] = scsi_exception_verdict(
                        int(exception.group(1), 16), int(exception.group(2), 16)
                    )
            elif key == SCSI_TEMPERATURE:
                scsi = True
                temperature = safe_temperature_conversion(value)
                if temperature:
                    results["temperature_celsius"] = temperature
            elif key in SCSI_ENDURANCE:
                scsi = True
                endurance_used = safe_int_conversion(value)

        # smartctl's SCSI printer writes the ATA header too: name it for what
        # it is. Only percentage_used read device_type here, and the server
        # reads none of it (it keys on the device name).
        if scsi and current_section == "ata":
            results["device_type"] = "scsi"

        # If it's an NVMe device and nvme-cli is available, get enhanced info.
        # The probe is memoized by the caller, so this runs `nvme version` at
        # most once per tick no matter how many NVMe devices are present.
        if (
            current_section == "nvme"
            and _NVME_CONTROLLER.fullmatch(device.path)
            and nvme_available()
        ):
            nvme_info = get_nvme_enhanced_info(device.path)
            results.update(nvme_info)

        # Calculate unified percentage_used
        facts = {**identity, **results}
        percentage_used = calculate_percentage_used(
            facts,
            model_family=facts.get('model_family'),
            device_model=facts.get('device_model'),
            endurance_used=endurance_used,
            attribute_names=attribute_names,
        )
        if percentage_used is not None:
            results['percentage_used'] = percentage_used

        return results

    except Exception as e:
        log(f"Error fetching storage info for device: {device.name}: {e}", 'error')
        _read_failed(device, e)
        return None

def scsi_exception_verdict(asc, ascq):
    """FAILED for a failure the drive predicts (asc 0x5D), WARNING for any
    other informational exception (see SCSI_HEALTH_STATUS)."""
    if asc == SCSI_ASC_IMPENDING_FAILURE and ascq != SCSI_ASCQ_TEST:
        return "FAILED"
    return SCSI_HEALTH_WARNING

def safe_int_conversion(value, base=10):
    """Safely convert a string to integer, handling various formats."""
    if not value:
        return None
    value = value.strip()
    try:
        # Direct parse first. With base 16 this correctly reads hex like
        # "0x0c" -> 12; the old digit-only strip dropped a-f, so an NVMe
        # "Critical Warning: 0x0c" became 0 and a failing drive read as healthy.
        return int(value, base)
    except (ValueError, TypeError):
        pass
    try:
        # Fall back for values with trailing text (e.g. "100 (raw)" or a
        # hypothetical annotated "0x0c (A)"). Drop a base-matching radix prefix
        # first, then take the LEADING run of valid characters and stop at the
        # first invalid one. Filtering the whole string instead would let the
        # annotation's letters bleed into the result (e.g. "0x0c (A)" -> 202).
        v = value.lower()
        for prefix, prefix_base in (("0x", 16), ("0o", 8), ("0b", 2)):
            if base == prefix_base and v.startswith(prefix):
                v = v[len(prefix):]
                break
        valid = set("0123456789abcdef"[:base] + "-")
        leading = ""
        for c in v:
            if c not in valid:
                break
            leading += c
        return int(leading, base)
    except (ValueError, TypeError):
        return None

def safe_temperature_conversion(value):
    """Safely extract temperature value from string."""
    if not value:
        return None
    try:
        # Extract first number before any unit or space
        parts = value.split(' ')[0]
        return safe_int_conversion(parts)
    except (ValueError, TypeError, IndexError):
        return None

def get_smartctl_version():
    """Return the smartctl version string, or None if smartctl is unavailable.

    Routes through _sudo_probe, so it doubles as the availability check: an
    unusable smartctl (absent, no passwordless sudo) -- or empty version output
    -- returns None quietly, letting the caller skip a separate probe.
    """
    out = _sudo_probe(["smartctl", "--version"])
    if out is None:
        return None
    # First line, or None if the tool printed nothing parseable.
    return out.split('\n')[0].strip() or None

def get_nvme_cli_version():
    """Return the nvme-cli version string, or None if nvme-cli is unavailable."""
    out = _sudo_probe(["nvme", "version"])
    if out is None:
        return None
    # First line, or None if the tool printed nothing parseable.
    return out.split('\n')[0].strip() or None

def get_storage_identification(device):
    """Get a disk's identification (device: a StorageDevice) using smartctl."""
    if _left_out(device):
        return None
    try:
        result = run_privileged(
            ["sudo", "-n", "smartctl", "-i", *device.smartctl_target()],
            capture_output=True, text=True, check=True,
            timeout=_DATA_SUBPROCESS_TIMEOUT,
            env=get_clean_env()
        )
        _read_answered(device)

        results = {"device": device.name}
        for line in result.stdout.splitlines():
            # Split on first occurrence of colon to handle values that might contain colons
            parts = line.split(':', 1)
            if len(parts) != 2:
                continue

            key = parts[0].strip()
            value = parts[1].strip()
            _note_identity(device, key, value)

            # Use direct mapping to get standardized key
            if key in STORAGE_IDENTIFICATION_ATTRIBUTES:
                results[STORAGE_IDENTIFICATION_ATTRIBUTES[key]] = value

        return results
    except Exception as e:
        log(f"Error fetching storage identification for device: {device.name}: {e}", 'error')
        _read_failed(device, e)
        return None

@debug('smart_storage_identification')
def smart_storage_identification():
    """Collect storage identification for all storage devices.
    Uses smartctl for all devices. Cached for 10 minutes (identification only
    changes on hotswapped drives).
    """
    return _cache.get_or_compute(
        "identification", 600, _compute_storage_identification
    )


def _compute_storage_identification():
    # Preserve the prior failure contract: if smartctl's version is unreadable,
    # emit nothing rather than a partial payload (the backend reads this shape).
    # get_smartctl_version() self-checks via `sudo -n`, so it doubles as the
    # availability gate -- no separate smartctl_available() shell-out.
    smartctl_version = get_smartctl_version()
    if smartctl_version is None:
        log("smartctl unavailable (not installed or no sudo permissions)", 'debug')
        return []

    devices = list_storage_devices()
    if not devices:
        log("No storage devices found", 'error')
        return []

    # Fetch the nvme-cli version only when an NVMe device is present, so
    # ATA-only hosts never shell out to `nvme version`. Identification
    # keys off the device path (its `smartctl -i` output has no SMART
    # section to parse, unlike the health collector). get_nvme_cli_version()
    # self-checks via `sudo -n` and returns None when nvme-cli is unusable,
    # so it doubles as the availability gate. The key stays in the payload
    # (null when absent) to keep the per-device shape stable.
    has_nvme = any(is_nvme_device(dev.path) for dev in devices)
    tool_versions = {
        "smartctl_version": smartctl_version,
        "nvme_cli_version": get_nvme_cli_version() if has_nvme else None,
    }
    data = _read_pass(devices, get_storage_identification)
    _tick_carry["timed_out"] = _pass_timed_out[0]
    _tick_carry["read"] = set(_pass_read)
    for device_info in data:
        device_info.update(tool_versions)
    return data


def _memoized_nvme_probe():
    """Build a zero-arg callable that runs nvme_cli_available() at most once.

    Passed to get_storage_info per tick so several NVMe drives share a single
    `nvme version` probe, while a host with no NVMe device (no parsed nvme
    section) never probes at all.
    """
    state = {}

    def probe():
        if "available" not in state:
            state["available"] = nvme_cli_available()
        return state["available"]

    return probe


@debug('smart_storage_health')
def smart_storage_health():
    """
    Collect health info for all storage devices.
    Uses smartctl for all devices and enhances NVMe devices with nvme-cli when available.
    Cached for 60 seconds.
    """
    return _cache.get_or_compute("health", 60, _compute_storage_health)


def _compute_storage_health():
    # What the identification pass of this tick saw, taken once.
    earlier = dict(_tick_carry)
    _tick_carry["timed_out"] = False
    _tick_carry["read"] = set()
    # No separate smartctl_available() gate: that was one extra `sudo -n
    # smartctl --version` spawn per tick duplicating both the capability gate
    # in collectors.py and the failure handling in list_storage_devices()
    # (which returns [] when smartctl is unusable).
    devices = list_storage_devices()
    if not devices:
        log("No storage devices found", 'error')
        return []

    # Probe nvme-cli at most once per tick (memoized) and only for
    # devices whose parsed SMART output is NVMe, matching the per-device
    # gate in get_storage_info. Hosts with no NVMe device never probe.
    nvme_probe = _memoized_nvme_probe()
    return _read_pass(devices, lambda dev: get_storage_info(dev, nvme_probe), earlier)
