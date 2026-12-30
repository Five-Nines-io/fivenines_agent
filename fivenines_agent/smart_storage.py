import json
import os
import re
import shutil
import subprocess
import time
from collections import Counter
from typing import NamedTuple, Optional

from fivenines_agent import sudo_refusals
from fivenines_agent.bounded import WorkerTimeout, call_bounded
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

# A disk's verdict, wear and temperature move slowly, and each smartctl is one
# more command sudo writes in the host's journal: the health pass reads the
# disks once in HEALTH_READ_INTERVAL seconds, measured from one pass's start to
# the next (285, not 300: a tick a little early must not wait for the next one).
# In between, the list it read last is sent again (_kept_health), so the server
# has a value a minute as before; a list goes at most once in
# HEALTH_MIN_INTERVAL seconds (the server can push a 5s interval). A pass is
# kept only when nothing is missing from it (_whole), else the next turn reads
# again, a minute later as before: its scan failed; READ_DEADLINE was spent
# before the last disk; a disk's read failed; or a disk, or one of its figures
# (an NVMe drive's come from nvme-cli), was read before and is not there. The
# server opens an alert on a disk that says nothing but read errors for 15
# minutes: with one failed read sent again for 5 of them, three such reads would
# make an alert. What is missing from SETTLED_PASSES passes in a row (a USB
# bridge that never answers) no longer counts.
#
# All of it is forgotten when the kernel's disks change (_disks_state, read
# without sudo), so a disk added, removed or replaced is read at that tick, and
# by a tick with the collector turned off (forget_kept_health).
#
# The health pass does not read in a tick whose identification pass refreshed,
# from its probe on, a scan that timed out included: the two would not fit
# under WatchdogSec=90 together (at most one tick in ten minutes). In turn,
# the identification pass does not refresh before a health pass has reached its
# reads since its last refresh that did (_health_read): under an interval of
# 600s or more its cache expires every tick, which would otherwise keep health
# from ever reading; it sends its last entries meanwhile. Each pass keeps the
# turn until its own scan lists disks, so neither starves the other whatever
# scans time out. A tick with nothing to send sends [], which the server reads
# as a failed report: it keeps every disk's verdict.
HEALTH_MIN_INTERVAL = 45
HEALTH_READ_INTERVAL = 285
SETTLED_PASSES = 20
_last_health_start: list = [None]
# The last pass kept: when it started, and what it read.
_kept_health: list = [None, []]
# Whether nothing was missing from the last pass (_whole).
_whole_pass: list = [False]
# The kernel's disks at the last turn, the figures read of each disk since they
# are these, and how many passes in a row each was missing from.
_last_disks: list = [None]
_known_figures: dict = {}
_missing_passes: dict = {}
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

# Standard SMART attribute names by ID. Ids 1-13 carry the generic names of
# smartmontools' drive database (drivedb.h, its DEFAULT entry), lowercased;
# the other ids keep the keys they always had (190's and the wear keys are
# read by the server). Up to 1.24.7 ids 6-11 were shifted by one (power-on
# hours shipped as spin_retry_count, #229) and 13 shared 201's key. smartctl itself gives 221 and 225 the names of 191
# (G-Sense_Error_Rate) and 193 (Load_Cycle_Count): their keys carry the id, so
# a drive reporting both ships both. The server reads none of these keys (it
# stores the verdict, and reads the temperature and wear keys below).
SMART_ATTRIBUTE_NAMES = {
    '1': 'raw_read_error_rate',
    '2': 'throughput_performance',
    '3': 'spin_up_time',
    '4': 'start_stop_count',
    '5': 'reallocated_sector_ct',
    '6': 'read_channel_margin',
    '7': 'seek_error_rate',
    '8': 'seek_time_performance',
    '9': 'power_on_hours',
    '10': 'spin_retry_count',
    '11': 'calibration_retry_count',
    '12': 'power_cycle_count',
    '13': 'read_soft_error_rate',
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
    '221': 'g_sense_error_rate_221',
    '222': 'loaded_hours',
    '223': 'load_retry_count',
    '224': 'load_friction',
    '225': 'load_cycle_count_225',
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

# Why a disk's health read failed (#252): the entry of such a disk carries
# `read_error`, one of these words, and no verdict of this read. Before, it
# carried nothing but its name, which the server reads as "no news" (it keeps
# the disk's last verdict): a disk that died or vanished kept its PASSED. The
# server keeps reading an entry without a verdict that way (a FAILED stays
# stored, its incident open); read_error is what tells it the read failed.
# - timeout: smartctl did not answer in the TIMEOUT_READ_ERROR_SECONDS or
#   more the read had (a read the pass deadline left less time is not read:
#   see get_storage_info);
# - refused: sudo did not run smartctl (no rule for the argv, a rule pinning
#   other arguments, requiretty, smartctl gone): its output has no smartctl
#   banner;
# - open_failed: smartctl could not open the disk, or the disk did not answer
#   its IDENTIFY (exit status bit 1: a disk pulled, dead, or gone from the
#   controller, "Smartctl open device: /dev/sdb failed: No such device");
# - no_smart_data: smartctl ran and printed no SMART data section (a USB
#   bridge it does not know, a device without SMART), or printed one but no
#   verdict, because a SMART command failed (exit status bit 2) or smartctl
#   printed its own "UNKNOWN!" ("SMART Status, Attributes and Thresholds
#   cannot be read", ataprint.cpp): a dying disk's typical answers. Shipped
#   as a verdict, UNKNOWN! would replace a stored FAILED. Such a read with
#   exit status bit 1 is open_failed, as above.
# A read whose smartctl a signal ended (a negative exit status, the OOM
# killer) is the agent's own failure, not the disk's: name alone.
# A disk the pass deadline left unread, and a MegaRAID or PERC virtual disk
# smartctl refuses (MEGARAID_VOLUME_REFUSAL), still ship their name alone.
READ_ERROR_TIMEOUT = "timeout"
READ_ERROR_REFUSED = "refused"
READ_ERROR_OPEN_FAILED = "open_failed"
READ_ERROR_NO_SMART_DATA = "no_smart_data"
# A healthy disk answers smartctl in well under a second, a slow one within a
# few: one that did not in 15s is a failed read. A read the pass deadline gave
# less (_timeout, after slow reads of other disks) is not one: the rotation
# gives each disk its full time once every N passes (_read_pass).
TIMEOUT_READ_ERROR_SECONDS = 15
# smartctl's exit status is a bit mask (smartctl(8) RETURN VALUES): bit 1 is
# "device open failed, or device did not return an IDENTIFY DEVICE
# structure". Bits 3-7 report a failing disk or logged errors on a read that
# still printed its data, which is parsed as any other.
SMARTCTL_OPEN_FAILED_BIT = 0x02
# Bit 2: "some SMART or other ATA command to the disk failed". Read only
# when the data section holds no verdict: a read that found one is parsed.
SMARTCTL_COMMAND_FAILED_BIT = 0x04
# The verdict smartctl prints when neither the SMART status nor the
# attributes could be read: no verdict (see READ_ERROR_NO_SMART_DATA).
SMARTCTL_UNKNOWN_VERDICT = "UNKNOWN"
# The banner smartctl prints first on every run ("smartctl 7.1 2020-04-05
# r5049 [x86_64-linux-...] (local build)"): output without it is sudo's.
_SMARTCTL_BANNER = re.compile(r"^smartctl [0-9]", re.MULTILINE)
# The last failed read of each disk name, (read_error, exit status): a disk
# whose read fails the same way on every pass is logged at error once, then
# at debug while it does (the pbs and ip posture); a read that works, or a
# failure of another kind, logs again.
_last_failed_read: dict = {}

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


def _read_pass(kind, devices, read, deadline=None):
    """Read each device (read(device, deadline): its entry, or None when the
    read failed) under one deadline, READ_DEADLINE seconds from the first
    call (a one-item list, see _timeout; the caller may pass its own to use
    what is left of it after the reads): in name order, starting at the disk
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
    if deadline is None:
        deadline = [None]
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


# One disk, two names (#385). A disk a MegaRAID controller passes through to
# the system (JBOD, non-RAID, a controller in HBA mode: common on Dell PERC
# H330/H730) is listed twice by `smartctl --scan`, as /dev/sdX and behind its
# controller (/dev/bus/<H> -d megaraid,<N>; smartd drops the second as "same
# identity"). The health pass reports such a disk once, under its /dev/sdX
# name, what it was reported under before #376, so no disk changes name.
#
# The server keys disks by name, keeps the last verdict of a listed disk
# whose verdict is blank, and reads a non-empty list as the whole set (a name
# left out loses its verdict, and a host's smart_disk_health incident
# resolves once no listed disk reads FAILED). A name dropped or a verdict
# replaced is therefore where a FAILED gets lost, so (see _JbodPairs):
# - two names are merged only on complete evidence: every disk on that
#   controller, behind it and as /dev/sdX on its SCSI host, read with an
#   identity in the same pass, and the two holding the same world wide name
#   (else, when either has none, the same serial number), a value no other
#   disk read in the pass holds and never an empty or placeholder one;
# - the merged entry ships the worst of the two paths' verdicts, each path's
#   the last a read through that path found in this process: a verdict
#   changes only by a read through the path that found it, and a merge
#   starts only once each path has one (else both names stay listed);
# - a pairing stays until a read contradicts it, so a disk does not flap
#   between one name and two from one pass to the next;
# - after a restart (the agent no longer knows what the server stored under a
#   /dev/sdX name), a /dev/sdX that may be such a disk ships no verdict but
#   FAILED until every disk behind its controller that may be its twin has
#   had a verdict read through it, which the server then holds under that
#   disk's own name (_JbodPairs._held).
# smartctl refuses a /dev/sdX that is the controller's own virtual disk with
# this message (smartmontools os_linux.cpp linux_scsi_device::
# autodetect_open, the same from 6.x to 7.5): no disk, so not one of the
# disks the evidence needs.
MEGARAID_VOLUME_REFUSAL = "DELL or MegaRaid controller"

# The identity lines of -i (smartmontools ataprint.cpp and scsiprint.cpp):
# an ATA drive's, also through the SAT layer behind a controller or a JBOD
# /dev/sdX ("LU WWN Device Id: 5 000c50 0a1b2c3d4"), and a SCSI drive's
# ("Logical Unit id: 0x5000c500a1b2c3d4", "Serial number:").
IDENTITY_KEYS = {
    "LU WWN Device Id": "wwn",
    "Logical Unit id": "wwn",
    "Serial Number": "serial",
    "Serial number": "serial",
}
# Serial numbers that name no drive: smartctl's own word for an empty one,
# and the fillers firmware writes. A value made only of 0, -, _, . and spaces
# is one too (_disk_identity).
_PLACEHOLDER_SERIALS = frozenset(
    {
        "[no information found]",
        "n/a",
        "na",
        "none",
        "null",
        "unknown",
        "not specified",
        "default string",
        "to be filled by o.e.m.",
    }
)

# The /dev/sdX disks the scan lists (smartctl looks for /dev/sd[a-z],
# /dev/sd[a-z][a-z]...): the only names a controller can also list.
_SD_DISK = re.compile(r"/dev/sd[a-z]+")
_MEGARAID_NAME = re.compile(r"bus([0-9]+)-megaraid[0-9]+")
# A world wide name as _disk_identity normalizes it: an NAA name.
_WWN = re.compile(r"[0-9a-f]{16}|[0-9a-f]{32}")
# /sys/block/<sdX>/device links to its SCSI device, named H:C:T:L: H is the
# SCSI host, the number smartctl puts in /dev/bus/<H> for a megaraid_sas
# controller (os_linux.cpp get_dev_megasas).
_SCSI_ADDRESS = re.compile(r"([0-9]+):[0-9]+:[0-9]+:[0-9]+")

# The sysfs read runs after the reads, within what is left of READ_DEADLINE
# and at most SYSFS_TIMEOUT, on a bounded.call_bounded worker abandoned when
# it does not answer (a kernfs lookup can stall under memory pressure, which
# is why io_topology bounds its walk too): no pass runs past what #376
# bounds. Single flight: while an abandoned read is still blocked, no other
# starts. Without its answer no disk is newly merged that pass.
SYSFS_TIMEOUT = 2
_SYSFS_MIN_SECONDS = 0.05
_stalled_sysfs: list = [None]


def _is_sd(device):
    return device.smartctl_type is None and bool(_SD_DISK.fullmatch(device.path))


def _megaraid_bus(name):
    """The controller's SCSI host of a disk named bus<H>-megaraid<N>."""
    return int(_MEGARAID_NAME.fullmatch(name).group(1))


def _disk_identity(facts):
    """(world wide name, serial number) a read found, each normalized (the
    WWN as bare lowercase hex digits, the serial stripped), or None when
    absent or a placeholder. A WWN is 16 or 32 hex digits (an NAA name),
    never all zeros or all ones."""
    wwn = (facts.get("wwn") or "").replace(" ", "").lower()
    if wwn.startswith("0x"):
        wwn = wwn[2:]
    if set(wwn) in ({"0"}, {"f"}) or not _WWN.fullmatch(wwn):
        wwn = ""
    serial = (facts.get("serial") or "").strip()
    if serial.lower() in _PLACEHOLDER_SERIALS:
        serial = ""
    return (
        wwn or None,
        serial if serial.strip("0-_. ") else None,
    )


# What a failed read's entry carries whatever the disk printed: a key beyond
# these is something the read did find (a temperature, an attribute).
_FAILED_READ_KEYS = {"device", "device_type", "read_error"}


def _verdict(entry):
    verdict = entry.get("smart_overall_health")
    return verdict if verdict and str(verdict).strip() else None


def _verdict_rank(verdict):
    """How bad a verdict is, read as the server reads it (any verdict
    containing FAIL is FAILED, one containing PASS is PASSED): 3 failed, 2
    any other word (a SAS drive's WARNING), 1 passed, 0 none."""
    if not verdict:
        return 0
    upper = str(verdict).upper()
    if "FAIL" in upper:
        return 3
    if "PASS" in upper:
        return 1
    return 2


def _worst(first, second):
    return first if _verdict_rank(first) >= _verdict_rank(second) else second


def _two_drives(first, second):
    """Whether two (wwn, serial) identities are two drives: two world wide
    names, else (one has none) two serial numbers."""
    if first[0] and second[0]:
        return first[0] != second[0]
    return bool(first[1] and second[1]) and first[1] != second[1]


def _same(sd, mega, wwns, serials):
    """Whether two identities read this pass are one drive: the same world
    wide name, held by no third disk read this pass; else, when either has
    none (absent or a placeholder) or the name is held by a third disk, the
    same serial number on the same terms."""
    sd_wwn, sd_serial = sd
    mega_wwn, mega_serial = mega
    if sd_wwn and mega_wwn:
        if sd_wwn != mega_wwn:
            return False
        if wwns[sd_wwn] == 2:
            return True
    return bool(sd_serial) and sd_serial == mega_serial and serials[sd_serial] == 2


def _scsi_host(name):
    match = _SCSI_ADDRESS.fullmatch(
        os.path.basename(os.path.realpath(f"/sys/block/{name}/device"))
    )
    return int(match.group(1)) if match else None


def _scsi_hosts(names, deadline):
    """{name: the SCSI host of /dev/<name>, or None when sysfs does not name
    one}, or None when sysfs was not read: too little left of the read
    deadline, an earlier read still blocked, no answer in time, or an
    error."""
    worker = _stalled_sysfs[0]
    if worker is not None and worker.is_alive():
        log(
            "smartctl: an earlier sysfs read is still blocked: no disk merged this time",
            "debug",
        )
        return None
    left = READ_DEADLINE if deadline[0] is None else deadline[0] - time.monotonic()
    timeout = min(SYSFS_TIMEOUT, left)
    if timeout < _SYSFS_MIN_SECONDS:
        log("smartctl: no time left to read sysfs: no disk merged this time", "debug")
        return None
    try:
        return call_bounded(
            lambda: {name: _scsi_host(name) for name in names},
            timeout,
            name="smart-sysfs",
        )
    except WorkerTimeout as e:
        _stalled_sysfs[0] = e.worker
        log(
            f"smartctl: sysfs did not answer in {timeout:.1f}s: no disk merged this time",
            "error",
        )
    except Exception as e:
        log(f"smartctl: sysfs read failed: {e}: no disk merged this time", "error")
    return None


class _JbodPairs:
    """The /dev/sdX disks the health pass reports merged with their twin
    behind a MegaRAID controller (#385, see MEGARAID_VOLUME_REFUSAL above),
    and what that takes: what this process has read through each name.

    pairs: sdX name -> its twin's name, merged. verdicts: name -> the last
    verdict a read through that name found. identities: name -> the
    (wwn, serial) its last read found. known: the sdX names whose verdict on
    the server this process accounts for (it shipped one, or merged them).
    relisted: the twins split off a pair whose last verdict ships under
    their own name until a read through them finds one. owed: shipped name
    -> {path: the failing verdict a read through that path found, shipped
    under that name}, each kept until a read through that path finds
    another verdict or another drive than the failing one (failed_as: path
    -> the identity its last failing read found, None when it found none);
    while any is kept, that name ships it
    (requirement 1, whatever else this pass decided). active: whether a
    scan of this process listed a disk behind a controller. All in memory:
    a restart starts empty (see _held).
    """

    def __init__(self):
        self.pairs = {}
        self.verdicts = {}
        self.identities = {}
        self.known = set()
        self.relisted = set()
        self.owed = {}
        self.failed_as = {}
        self.active = False
        self._serials = Counter()

    def apply(self, devices, entries, facts, hosts):
        """The entries to ship for this pass's reads: devices and entries in
        scan order, facts {device: what its read found, see get_storage_info}
        for each read that succeeded, hosts as _scsi_hosts returns it."""
        self.active = True
        entry = {device.name: e for device, e in zip(devices, entries)}
        read = {device.name: found for device, found in facts.items()}
        # The identities this pass's reads found; a read that found none
        # leaves the last one known.
        now = {name: _disk_identity(found) for name, found in read.items()}
        now = {name: identity for name, identity in now.items() if any(identity)}
        for name, identity in now.items():
            if _two_drives(self.identities.get(name, (None, None)), identity):
                # Another drive under that name (a disk replaced): what was
                # read through it was another drive's.
                self.verdicts.pop(name, None)
        # Each name's identity is what its last read found, never two reads
        # put together: a WWN and a serial read apart may be two drives'.
        self.identities.update(now)
        self._serials = Counter(
            identity[1] for identity in self.identities.values() if identity[1]
        )
        for name, e in entry.items():
            if _verdict(e):
                self.verdicts[name] = _verdict(e)
        self._settle(entry, now)
        megas = [device for device in devices if device.smartctl_type is not None]
        sds = [device for device in devices if _is_sd(device)]
        proven, complete = self._proof(megas, sds, read, now, hosts)

        for sd, mega in list(self.pairs.items()):
            if sd not in entry or self._contradicted(
                sd, mega, now, hosts, proven, complete
            ):
                del self.pairs[sd]
                log(
                    f"smartctl: {sd} and {mega} are no longer known as one disk: reported apart",
                    "info",
                )
                self.relisted.add(mega)
        for sd, mega in sorted(proven):
            if (
                sd not in self.pairs
                and mega not in self.pairs.values()
                and self.verdicts.get(sd)
                and self.verdicts.get(mega)
            ):
                self.pairs[sd] = mega
                log(f"smartctl: {sd} and {mega} are one disk: reported as {sd}", "info")
        merged = set(self.pairs.values())
        self.relisted -= merged

        shipped = {}
        for device in devices:
            name = device.name
            if name in merged:
                continue
            if name in self.pairs:
                shipped[name] = self._merged(name, entry)
            elif name in self.relisted and not _verdict(entry[name]):
                # Split off its pair: the server may hold nothing under this
                # name (the FAILED it found lived under the sdX name), so its
                # last verdict ships until a read through it finds one.
                shipped[name] = {**entry[name]}
                if self.verdicts.get(name):
                    shipped[name]["smart_overall_health"] = self.verdicts[name]
            else:
                self.relisted.discard(name)
                shipped[name] = entry[name]
        for device in sds:
            if device.name in shipped and device.name not in self.pairs:
                shipped[device.name] = self._held(device.name, shipped, megas, hosts)
        for name, e in shipped.items():
            self._owe(name, e)
        # A failing verdict owed to a path that ships one under its own name
        # this pass is not lost (a pair split): the name it lived under
        # ships its own verdict meanwhile.
        failing = {
            name
            for name, e in shipped.items()
            if _verdict_rank(_verdict(e)) == 3 or name in self.owed.get(name, {})
        }
        for name, e in shipped.items():
            owed = {
                path: verdict
                for path, verdict in self.owed.get(name, {}).items()
                if path == name or path not in failing
            }
            if owed and _verdict_rank(_verdict(e)) < 3:
                shipped[name] = {**e, "smart_overall_health": owed[min(owed)]}
        return [shipped[device.name] for device in devices if device.name in shipped]

    def _settle(self, entry, now):
        """Forget each failing verdict owed that a read through the path
        that found it settles this pass: another verdict, or another drive
        than the one its failing read found (a disk replaced, when that read
        found an identity: what is remembered through that path was the
        other drive's), then note what each failing read of this pass
        found."""
        for owed in self.owed.values():
            for path in list(owed):
                verdict = _verdict(entry.get(path, {}))
                failed = self.failed_as.get(path)
                if 0 < _verdict_rank(verdict) < 3:
                    del owed[path]
                elif path in now and failed and _two_drives(failed, now[path]):
                    del owed[path]
                    if not verdict:
                        self.verdicts.pop(path, None)
        self.owed = {name: owed for name, owed in self.owed.items() if owed}
        for name, e in entry.items():
            if _verdict_rank(_verdict(e)) == 3:
                self.failed_as[name] = now.get(name)

    def _owe(self, name, e):
        """A failing verdict shipped under a name is owed to the paths whose
        last verdict it is (that name, its twin when merged) until they
        settle it (_settle): while one is owed, that name ships it."""
        if _verdict_rank(_verdict(e)) < 3:
            return
        owed = self.owed.setdefault(name, {})
        for path in [name, self.pairs[name]] if name in self.pairs else [name]:
            if _verdict_rank(self.verdicts.get(path)) == 3:
                owed.setdefault(path, self.verdicts[path])

    def _proof(self, megas, sds, read, now, hosts):
        """(the (sdX, twin) pairs this pass proves, the controllers it read
        whole). A controller is read whole when every disk behind it and
        every /dev/sdX on its SCSI host (but the virtual disks smartctl
        refuses) was read with an identity this pass; nothing is proven
        without sysfs naming the host of every /dev/sdX listed, and nothing
        by a serial unless every disk there was read with one."""
        if (
            not megas
            or hosts is None
            or any(hosts.get(device.name) is None for device in sds)
        ):
            return set(), set()
        wwns = Counter(identity[0] for identity in now.values())
        serials = Counter(identity[1] for identity in now.values())
        candidates = {}
        complete = set()
        for bus in sorted({_megaraid_bus(device.name) for device in megas}):
            behind = [
                device.name for device in megas if _megaraid_bus(device.name) == bus
            ]
            beside = [
                device.name
                for device in sds
                if hosts[device.name] == bus
                and not read.get(device.name, {}).get("volume")
            ]
            if not all(name in now for name in behind + beside):
                continue
            complete.add(bus)
            # A serial proves a pair only when this pass read the serial of
            # every disk there: one read without it may hold it too.
            known = all(now[name][1] for name in behind + beside)
            by_serial = serials if known else Counter()
            for mega in behind:
                candidates[mega] = [
                    sd for sd in beside if _same(now[sd], now[mega], wwns, by_serial)
                ]
        # A pair is proven when each is the other's only match: an sdX two
        # controller disks would each be one drive with (a WWN match beside
        # a serial match) proves neither, nor does a controller disk
        # matching two.
        claimed = Counter(sd for twins in candidates.values() for sd in twins)
        proven = {
            (twins[0], mega)
            for mega, twins in candidates.items()
            if len(twins) == 1 and claimed[twins[0]] == 1
        }
        return proven, complete

    def _contradicted(self, sd, mega, now, hosts, proven, complete):
        """Whether this pass shows a merged pair is not one disk: sysfs puts
        the sdX on another host, the controller was read whole and the pair
        is not proven (unless the scan left the twin out and the sdX read
        found its drive), or a read this pass found another identity than
        its twin's last one."""
        bus = _megaraid_bus(mega)
        if hosts is not None and hosts.get(sd) not in (None, bus):
            return True
        if bus in complete and (sd, mega) not in proven:
            # The scan left the twin out: the pair stays only when this
            # pass's sdX read found the twin's drive and proves the sdX
            # with no other disk (a volume reusing the name, or the drive
            # moved to another device id, splits it).
            kept = (
                mega not in now
                and sd in now
                and self._twin_of(sd, mega)
                and not any(other == sd for other, _ in proven)
            )
            if not kept:
                return True
        return (sd in now or mega in now) and self._differ(sd, mega)

    def _differ(self, first, second):
        """Whether the last reads of two names found two drives."""
        return _two_drives(
            self.identities.get(first, (None, None)),
            self.identities.get(second, (None, None)),
        )

    def _twin_of(self, first, second):
        """Whether the last reads of two names found one drive beyond doubt:
        one world wide name, else (neither has one) one serial number no
        other name's last read holds. A WWN on one side only proves
        nothing: the serial it would fall back on may be another drive's."""
        first_wwn, first_serial = self.identities.get(first, (None, None))
        second_wwn, second_serial = self.identities.get(second, (None, None))
        if first_wwn or second_wwn:
            return first_wwn == second_wwn
        return (
            bool(first_serial)
            and first_serial == second_serial
            and self._serials[first_serial] == 2
        )

    def _merged(self, sd, entry):
        """The merged entry, under the sdX name: the sdX read's data (else
        its twin's, else a failed read's read_error, else nothing but the
        name), with the worst of the two
        paths' last verdicts, also when neither was read this pass (on the
        first merge the server holds the sdX path's verdict alone)."""
        twin = entry.get(self.pairs[sd], {"device": sd})
        # A path read this pass (not merely its name, or a read_error, #252):
        # the disk was read through the other path when only it was. Read
        # through neither, the entry carries a path's read_error, if any,
        # that of a failed read which still printed data first.
        paths = (entry[sd], twin)
        failed = [e for e in paths if "read_error" in e]
        base = next(
            (e for e in paths if len(e) > 1 and "read_error" not in e),
            next(
                (e for e in failed if set(e) - _FAILED_READ_KEYS),
                next(iter(failed), entry[sd]),
            ),
        )
        self.known.add(sd)
        merged = {**base, "device": sd}
        worst = _worst(self.verdicts.get(sd), self.verdicts.get(self.pairs[sd]))
        if worst:
            merged["smart_overall_health"] = worst
        return merged

    def _held(self, sd, shipped, megas, hosts):
        """An unmerged sdX's entry. Until this process has shipped a verdict
        under that name, the server may hold one a merged entry of an
        earlier process shipped, the worst of both paths, where a FAILED
        found behind the controller may live: it ships no verdict but a
        failing one, unless each disk behind its controller (behind any,
        when sysfs did not name its host) that may be its twin has had a
        verdict read through it in this process (the server then holds it
        under that disk's own name, listed in this payload, or in its
        merged entry). When the last reads found its identity behind the
        controller, those disks are its twin; else any disk there is, but
        one whose last read found another drive (_differ). A /dev/sdX behind
        no controller of the scan never holds one: after a restart, a FAILED
        an earlier process found only behind the controller is replaced by
        the sdX read when the scan lists no disk behind it (a known limit,
        since nothing remembered survives a restart; holding every /dev/sdX
        of a MegaRAID host instead would hold a disk whose scan never lists
        its twin for good). The hold lasts as long as a disk that may be the
        twin gets no verdict, so a controller disk whose read always fails
        keeps a possible twin's PASSED out of the payload for the life of
        the process (requirement 1: the sdX path alone never clears what the
        other path may have found)."""
        e = shipped[sd]
        verdict = _verdict(e)
        if sd in self.known:
            return e
        host = hosts.get(sd) if hosts else None
        twins = [
            device.name
            for device in megas
            if host is None or _megaraid_bus(device.name) == host
        ]
        matching = [name for name in twins if self._twin_of(sd, name)]
        # A serial alone names the twin only when the last read of every
        # disk there found its serial: one whose serial is unknown may hold
        # it too.
        if matching and (
            self.identities.get(sd, (None, None))[0]
            or all(self.identities.get(name, (None, None))[1] for name in twins)
        ):
            twins = matching
        if all(self.verdicts.get(name) or self._differ(sd, name) for name in twins):
            if verdict:
                self.known.add(sd)
            return e
        if _verdict_rank(verdict) == 3:
            # A failing verdict always ships, but proves nothing about what
            # the twin found: the hold stays.
            return e
        return {key: value for key, value in e.items() if key != "smart_overall_health"}


_jbod = _JbodPairs()


def list_storage_devices():
    """List the disks smartctl finds (StorageDevice, see parse_scan_line),
    each name once: a second line naming a disk already listed is dropped
    (two 3SNIC sssraid disks share one path, read without their option).

    None when the scan failed.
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
        return None
    if not devices and result.returncode != 0:
        return None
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

def get_storage_info(device, nvme_available=lambda: False, deadline=None, facts=None):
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

    A read that found no SMART data section returns the disk's name and its
    read_error (see READ_ERROR_TIMEOUT), never a verdict: the server keeps
    the last one it stored. So does a read smartctl did not answer in the
    TIMEOUT_READ_ERROR_SECONDS or more it had; one the pass deadline gave
    less time to is None (not read), and so is an error of the agent's own.

    facts, when given, is filled once smartctl answered with what the JBOD
    dedup (#385, see _JbodPairs) needs and the entry never ships: "wwn" and
    "serial" (the drive's own identity, read from the INFORMATION section,
    see _disk_identity) and "volume" (smartctl refused the device as a
    MegaRAID or PERC virtual disk). A read that raised fills nothing.
    """
    timeout = _timeout(deadline)
    if timeout is None:
        return None
    read_facts = {"wwn": None, "serial": None, "volume": False}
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
        if proc_result.returncode < 0:
            log(
                f"smartctl: reading {device.name} ended by signal"
                f" {-proc_result.returncode}: not read this time",
                'error',
            )
            return None
        storage_stats = proc_result.stdout.splitlines()

        identity = {}
        attribute_names = {}
        endurance_used = None
        scsi = False
        # Skip header lines until we find the SMART data section
        found_section = False
        unknown_verdict = False
        current_section = None
        for stats in storage_stats:
            if MEGARAID_VOLUME_REFUSAL in stats:
                read_facts["volume"] = True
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
                if sep and key in IDENTITY_KEYS:
                    read_facts[IDENTITY_KEYS[key]] = value.strip()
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
                if value.startswith(SMARTCTL_UNKNOWN_VERDICT):
                    unknown_verdict = True
                else:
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

        if not found_section and not read_facts["volume"]:
            if facts is not None:
                facts.update(read_facts)
            return _failed_read(device, proc_result)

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
        drive = {**identity, **results}
        percentage_used = calculate_percentage_used(
            drive,
            model_family=drive.get('model_family'),
            device_model=drive.get('device_model'),
            endurance_used=endurance_used,
            attribute_names=attribute_names,
        )
        if percentage_used is not None:
            results['percentage_used'] = percentage_used

        if facts is not None:
            facts.update(read_facts)
        if _verdict(results) is None and found_section and (
            unknown_verdict
            or proc_result.returncode
            & (SMARTCTL_OPEN_FAILED_BIT | SMARTCTL_COMMAND_FAILED_BIT)
        ):
            # A data section with no verdict (none, or a blank one),
            # smartctl saying a command failed or that it cannot read one:
            # the read failed, whatever else it printed (kept).
            results.pop("smart_overall_health", None)
            results["read_error"] = _read_failure(device, proc_result)
        else:
            _last_failed_read.pop(device.name, None)
        return results

    except subprocess.TimeoutExpired:
        if timeout < TIMEOUT_READ_ERROR_SECONDS:
            log(
                f"smartctl: {device.name} did not answer in the {timeout:.0f}s left"
                " of this pass: not read this time",
                'error',
            )
            return None
        _log_failed_read(
            device.name,
            (READ_ERROR_TIMEOUT, None),
            f"smartctl: {device.name} did not answer in {timeout:.0f}s: read failed",
        )
        return {"device": device.name, "read_error": READ_ERROR_TIMEOUT}
    except Exception as e:
        log(f"Error fetching storage info for device: {device.name}: {e}", 'error')
        return None


def _failed_read(device, proc_result):
    """The entry of a disk whose smartctl read printed no SMART data section
    (#252): its name and why (see READ_ERROR_TIMEOUT), logged."""
    return {"device": device.name, "read_error": _read_failure(device, proc_result)}


def _read_failure(device, proc_result):
    """Why a smartctl read that answered failed (a READ_ERROR_* word),
    logged."""
    if not _SMARTCTL_BANNER.search(proc_result.stdout):
        reason = READ_ERROR_REFUSED
    elif proc_result.returncode & SMARTCTL_OPEN_FAILED_BIT:
        reason = READ_ERROR_OPEN_FAILED
    else:
        reason = READ_ERROR_NO_SMART_DATA
    said = (proc_result.stdout.strip() or proc_result.stderr.strip()).splitlines()
    _log_failed_read(
        device.name,
        (reason, proc_result.returncode),
        f"smartctl: no SMART data read from {device.name} ({reason}, exit status"
        f" {proc_result.returncode}): {log_safe(said[-1] if said else '')}",
    )
    return reason


def _log_failed_read(name, failure, message):
    """Log a failed read at error the first time the disk fails that way,
    at debug while it keeps failing the same way (see _last_failed_read)."""
    repeated = _last_failed_read.get(name) == failure
    _last_failed_read[name] = failure
    log(message, 'debug' if repeated else 'error')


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
    # Preserve the prior failure contract: if smartctl's version is unreadable,
    # emit nothing rather than a partial payload (the backend reads this shape).
    # get_smartctl_version() self-checks via `sudo -n`, so it doubles as the
    # availability gate -- no separate smartctl_available() shell-out.
    smartctl_version = get_smartctl_version()
    if smartctl_version is None:
        log("smartctl unavailable (not installed or no sudo permissions)", 'debug')
        # Identification cannot read at all: keeping the turn would leave
        # the health pass none under a long interval, and the deferred
        # passes until its next refresh send what it read now: nothing.
        _health_read[0] = False
        _last_identification[0] = []
        return []

    devices = list_storage_devices()
    if not devices:
        log("No storage devices found", 'error')
        return []
    # Only an identification pass that reaches its reads hands the turn to
    # the health pass (see HEALTH_MIN_INTERVAL), as only a health pass that
    # reaches its reads hands it back: each pass keeps its turn until its
    # own scan lists disks. Handed over before the scan, under a 900s
    # interval with scans that answer, time out, time out, identification
    # met a timed-out scan at every refresh after its first.
    _health_read[0] = False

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
    Read once every HEALTH_READ_INTERVAL seconds, and not in a tick whose
    identification pass read the disks; the last list read is sent again in
    between, and [] when there is none to send (see HEALTH_MIN_INTERVAL).
    """
    identified, _identified[0] = _identified[0], False
    started = time.monotonic()
    last = _last_health_start[0]
    if last is not None and started - last < HEALTH_MIN_INTERVAL:
        return []
    # Before the disks are read: one that comes meanwhile is one the next tick
    # sees.
    disks = _disks_state()
    if disks != _last_disks[0]:
        _last_disks[0] = disks
        forget_kept_health()
    kept_at, kept = _kept_health
    if kept_at is not None and started - kept_at < HEALTH_READ_INTERVAL:
        _last_health_start[0] = started
        return kept
    if identified:
        return []
    _last_health_start[0] = started
    entries = _compute_storage_health()
    if _whole_pass[0]:
        _kept_health[:] = [started, entries]
    return entries


def forget_kept_health():
    """The collector is off in this tick: once it is on again the disks are
    read, never answered with what they said before (a disk may have been
    replaced meanwhile)."""
    _kept_health[:] = [None, []]
    _known_figures.clear()
    _missing_passes.clear()


def _whole(entries, complete):
    """Whether nothing is missing from what a pass read (entries, as each path
    of each disk gave them; complete: whether every read could be made), so that
    it can be sent again for 5 minutes (see HEALTH_MIN_INTERVAL)."""
    read = {
        entry["device"]: {key for key, value in entry.items() if value is not None}
        for entry in entries
    }
    missing = {(name, "") for name, figures in read.items() if "read_error" in figures}
    for name, figures in _known_figures.items():
        missing |= {(name, key) for key in figures - read.get(name, set())}
    counts = {what: _missing_passes.get(what, 0) + 1 for what in missing}
    _missing_passes.clear()
    _missing_passes.update(counts)
    for name, figures in read.items():
        _known_figures.setdefault(name, set()).update(figures - {"read_error"})
    return complete and all(count > SETTLED_PASSES for count in counts.values())


def _disks_state():
    """The disks the kernel has, each with the number sysfs gave it when it
    came: a disk replaced under the same name has another. A disk behind a RAID
    controller is not there. None when it cannot be read."""
    try:
        return {
            name: os.lstat(f"/sys/block/{name}").st_ino
            for name in os.listdir("/sys/block")
            if name.startswith(("sd", "nvme"))
        }
    except OSError:
        return None


def _compute_storage_health():
    # No separate smartctl_available() gate: that was one extra `sudo -n
    # smartctl --version` spawn per tick duplicating both the capability gate
    # in collectors.py and the failure handling in list_storage_devices()
    # (which returns [] when smartctl is unusable).
    devices = list_storage_devices()
    if not devices:
        _whole_pass[0] = devices is not None and _whole([], True)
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
    facts = {}
    complete = [True]

    def read(device, deadline):
        found = {}
        entry = get_storage_info(device, nvme_probe, deadline, found)
        if entry is None:
            complete[0] = False
        if found:
            facts[device] = found
        return entry

    deadline: list = [None]
    entries = _read_pass("health", devices, read, deadline)
    _whole_pass[0] = _whole(entries, complete[0] and _timeout(deadline) is not None)
    if not _jbod.active and not any(dev.smartctl_type is not None for dev in devices):
        # A host whose scan never listed a disk behind a controller: nothing
        # to merge, nothing remembered to keep current.
        return entries
    # A disk a MegaRAID controller passes through is listed twice (#385, see
    # _JbodPairs): sysfs names the SCSI host of each /dev/sdX, read within
    # what is left of the read deadline.
    sds = [dev.name for dev in devices if _is_sd(dev)]
    hosts = _scsi_hosts(sds, deadline) if sds else None
    return _jbod.apply(devices, entries, facts, hosts)
