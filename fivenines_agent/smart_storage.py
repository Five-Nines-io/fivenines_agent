import json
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

# A host behind a MegaRAID controller (#376) can list dozens of disks, each a
# real read through the controller, and a stalled controller answers none of
# them: 24 reads at 30s + 2s each would run far past WatchdogSec=90. So each
# pass (identification, health) reads its disks one after another under ONE
# deadline, READ_DEADLINE seconds after the scan: every smartctl and nvme-cli
# call gets min(30s, what is left) and none starts with under
# _MIN_CALL_SECONDS left (run_privileged gives a call up at its timeout + 2s).
# A pass's scan (30s + 2s) and its reads (30s + 2s) end within 64s, whatever
# the disks and controllers do. The sudo probes (smartctl --version, nvme
# version) run before the deadline, as on main (see TODOS.md).
READ_DEADLINE = 30
_MIN_CALL_SECONDS = 1

# How many passes of each kind ran. A pass reads its disks in name order (a
# stable order, whatever the scan's) starting at the disk at count mod N, so
# each of N disks is read FIRST, with the full 30s, once every N passes,
# whatever the others do (slow, timing out, behind a stalled controller).
_passes = {"identification": 0, "health": 0}

# The health pass reads at most once in HEALTH_MIN_INTERVAL seconds, measured
# from one pass's start to the next (main read it at most once a minute; the
# server can push a 5s interval). It does not read in a tick whose
# identification pass refreshed, from its probe on, a scan that timed out
# included: the two would not fit under WatchdogSec=90 together (at most one
# tick in ten minutes). In turn, the identification pass does not refresh
# before a health pass has reached its reads since its last refresh
# (_health_read): under an interval of 600s or more its cache expires every
# tick, which would otherwise keep health from ever reading; it sends its last entries meanwhile. A tick whose health
# pass does not read sends [], which the server reads as a failed report: it
# keeps every disk's verdict.
HEALTH_MIN_INTERVAL = 45
_last_health_start: list = [None]
_identified: list = [False]
_health_read: list = [True]
_last_identification: list = [[]]


def _timeout(deadline):
    """The timeout of a call made under deadline (see _read_pass; None for no
    deadline): min(30s, what is left), or None when less than
    _MIN_CALL_SECONDS is left and the call must not start. The first call
    opens the deadline, READ_DEADLINE from then, and gets all of it."""
    if deadline is None:
        return _DATA_SUBPROCESS_TIMEOUT
    if deadline[0] is None:
        deadline[0] = time.monotonic() + READ_DEADLINE
        return min(_DATA_SUBPROCESS_TIMEOUT, READ_DEADLINE)
    left = deadline[0] - time.monotonic()
    if left < _MIN_CALL_SECONDS:
        return None
    return min(_DATA_SUBPROCESS_TIMEOUT, left)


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


def _read_pass(kind, devices, read):
    """Read each device (read(device, deadline): its entry, or None when the
    read failed) under one deadline, READ_DEADLINE seconds from the first
    call (a one-item list, see _timeout): in name order, starting at the disk
    at this kind's pass count mod N (_passes).

    Returns one entry per device, in scan order. A device not read (its read
    failed, or the deadline came before its turn) is listed with nothing but
    its name, never left out: the server keeps the last verdict of a listed
    disk whose verdict is blank, while a non-empty list it reads as the whole
    set, so a disk left out would lose its stored FAILED verdict.
    """
    order = sorted(devices, key=lambda device: device.name)
    start = _passes[kind] % len(order)
    _passes[kind] += 1
    deadline: list = [None]
    entries = {}
    for step in range(len(order)):
        device = order[(start + step) % len(order)]
        if deadline[0] is not None and deadline[0] - time.monotonic() < _MIN_CALL_SECONDS:
            log(
                f"smartctl: the {READ_DEADLINE}s to read the disks are spent:"
                f" {len(order) - step} disk(s) not read this time, from {device.name}",
                'error',
            )
            break
        entries[device] = read(device, deadline)
    return [entries.get(device) or {"device": device.name} for device in devices]


def list_storage_devices():
    """List the disks smartctl finds (StorageDevice, see parse_scan_line),
    each name once: a second line naming a disk already listed is dropped
    (two 3SNIC sssraid disks share one path, read without their option).

    [] when the scan failed.
    """
    devices = []
    names = set()
    try:
        result = run_privileged(
            ['sudo', '-n', 'smartctl', '--scan'],
            capture_output=True, timeout=_DATA_SUBPROCESS_TIMEOUT,
            env=get_clean_env()
        )
        lines = result.stdout.decode().splitlines()
        for line in lines:
            device = parse_scan_line(line)
            if device is not None and device.name not in names:
                names.add(device.name)
                devices.append(device)
    except Exception as e:
        log(f"Error fetching storage devices: {e}", 'error')
        return []
    return devices

def is_nvme_device(device):
    """Check if a device is an NVMe device."""
    return device.startswith('/dev/nvme')

def get_nvme_enhanced_info(device, timeout=_DATA_SUBPROCESS_TIMEOUT):
    """Get additional NVMe-specific information using nvme-cli."""
    try:
        result = run_privileged(
            ["sudo", "-n", "nvme", "smart-log", device, "-o", "json"],
            capture_output=True, text=True, check=True,
            timeout=timeout,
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

def get_storage_info(device, nvme_available=lambda: False, deadline=None):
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

    Every call of the read ends by deadline (see _timeout); None when too
    little is left before it to start the smartctl read.
    """
    timeout = _timeout(deadline)
    if timeout is None:
        return None
    try:
        results = {
            "device": device.name
        }
        proc_result = run_privileged(
            ['sudo', '-n', 'smartctl', *HEALTH_SMARTCTL_ARGS, *device.smartctl_target()],
            capture_output=True, text=True,
            timeout=timeout,
            env=get_clean_env()
        )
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
            timeout = _timeout(deadline)
            if timeout is not None:
                results.update(get_nvme_enhanced_info(device.path, timeout))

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

def get_storage_identification(device, deadline=None):
    """Get a disk's identification (device: a StorageDevice) using smartctl.

    None when the read failed, or when too little is left before deadline."""
    timeout = _timeout(deadline)
    if timeout is None:
        return None
    try:
        result = run_privileged(
            ["sudo", "-n", "smartctl", "-i", *device.smartctl_target()],
            capture_output=True, text=True, check=True,
            timeout=timeout,
            env=get_clean_env()
        )

        results = {"device": device.name}
        for line in result.stdout.splitlines():
            # Split on first occurrence of colon to handle values that might contain colons
            parts = line.split(':', 1)
            if len(parts) != 2:
                continue

            key = parts[0].strip()
            value = parts[1].strip()

            # Use direct mapping to get standardized key
            if key in STORAGE_IDENTIFICATION_ATTRIBUTES:
                results[STORAGE_IDENTIFICATION_ATTRIBUTES[key]] = value

        return results
    except Exception as e:
        log(f"Error fetching storage identification for device: {device.name}: {e}", 'error')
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
    if not _health_read[0]:
        log("smartctl: identification refresh deferred: no health read since the last one", 'debug')
        return _last_identification[0]
    # From here on this tick's health pass does not read (see
    # HEALTH_MIN_INTERVAL), whatever the probe and the scan do.
    _identified[0] = True
    _health_read[0] = False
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
    data = _read_pass("identification", devices, get_storage_identification)
    for device_info in data:
        device_info.update(tool_versions)
    _last_identification[0] = data
    return data


def _memoized_nvme_probe():
    """Build a zero-arg callable that runs nvme_cli_available() at most once.

    Passed to get_storage_info per tick so several NVMe drives share a single
    `nvme version` probe, while a host with no NVMe device never probes at
    all.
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
    Read at most once every HEALTH_MIN_INTERVAL seconds, and not in a tick
    whose identification pass read the disks: [] then (see
    HEALTH_MIN_INTERVAL).
    """
    identified, _identified[0] = _identified[0], False
    started = time.monotonic()
    last = _last_health_start[0]
    if identified or (last is not None and started - last < HEALTH_MIN_INTERVAL):
        return []
    _last_health_start[0] = started
    return _compute_storage_health()


def _compute_storage_health():
    # No separate smartctl_available() gate: that was one extra `sudo -n
    # smartctl --version` spawn per tick duplicating both the capability gate
    # in collectors.py and the failure handling in list_storage_devices()
    # (which returns [] when smartctl is unusable).
    devices = list_storage_devices()
    if not devices:
        log("No storage devices found", 'error')
        return []
    # Only a health pass that reaches its reads lets identification refresh
    # again (see HEALTH_MIN_INTERVAL): one whose scan failed read nothing.
    _health_read[0] = True

    # Probe nvme-cli at most once per tick (memoized), only when the scan
    # lists an NVMe controller (get_storage_info consults it only for one),
    # and before the read deadline opens: a sudo probe is not bounded by it.
    # Hosts with no NVMe device never probe.
    nvme_probe = _memoized_nvme_probe()
    if any(_NVME_CONTROLLER.fullmatch(dev.path) for dev in devices):
        nvme_probe()
    return _read_pass(
        "health", devices, lambda dev, deadline: get_storage_info(dev, nvme_probe, deadline)
    )
