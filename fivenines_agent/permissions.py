"""
Permission probing for fivenines agent.
Detects what capabilities are available based on user permissions.
"""

import os
import shutil
import subprocess
import time
from functools import partial

import psutil

from fivenines_agent import sudo_refusals
from fivenines_agent.bounded import WorkerTimeout, call_bounded
from fivenines_agent.debug import log, write_line
from fivenines_agent.docker import unix_socket_path
from fivenines_agent.env import is_windows
from fivenines_agent.icmp import ping_refusal
from fivenines_agent.openvpn import probe_management_access
from fivenines_agent.qemu import DEFAULT_LIBVIRT_URI
from fivenines_agent.scrub import log_safe
from fivenines_agent.subprocess_utils import get_clean_env
from fivenines_agent.windows_services import probe_access as probe_services_access
from fivenines_agent.windows_update import probe_access as probe_windows_update_access
from fivenines_agent.wireguard import (
    WG_DUMP_ARGV,
    WG_DUMP_TIMEOUT,
    split_sudo_stderr,
)

# Full re-probe interval in seconds (5 minutes): every capability is re-checked
# on this cadence to catch regressions and newly-relevant capabilities.
REPROBE_INTERVAL = 300

# Selective gap re-probe backoff (seconds). A capability that is enabled
# in server config but probed False was re-probed EVERY tick by default -- for
# a permanently-missing one (no sudoers entry, the fleet-wide steady state on
# many hosts) that is a sudo/subprocess spawn per capability per tick,
# forever. After each consecutive False the next re-probe is delayed
# exponentially from the base. The cap is 120s, NOT the full-probe interval:
# the gap probe exists so a just-granted permission appears fast (the
# onboarding flow: operator enables the feature, THEN installs sudoers a few
# minutes later -- by which point the backoff has already climbed), and a cap
# equal to REPROBE_INTERVAL would make it no better than the full probe.
# 120s keeps worst-case detection at ~2 ticks while still roughly halving the
# steady-state spawn cost at the default 60s interval (and cutting far more at
# shorter warmup intervals). The first probe of a newly-pending capability is
# always immediate; force_refresh / SIGHUP / the recheck token clear the
# backoff (full probes recheck everything anyway).
GAP_PROBE_BACKOFF_BASE = 60
GAP_PROBE_BACKOFF_MAX = 120

# Hard timeout (seconds) for the libvirt openReadOnly probe. The probe runs in a
# worker thread and is abandoned past this deadline: a wedged libvirt stack
# (socket activation, daemon handshake, polkit, NSS) can otherwise block, and
# the probe runs synchronously in the agent's main loop -> it would stall ALL
# metric collection, not just QEMU.
LIBVIRT_PROBE_TIMEOUT = 3

# Max chars for stdout/stderr in debug logs
DEBUG_OUTPUT_LIMIT = 500

# Default deadline for a `sudo -n` capability probe. A probe that reads a
# version string answers instantly; the ceiling only exists so a slow sudoers
# backend cannot stall the collection loop.
SUDO_PROBE_TIMEOUT = 5

# Probe argvs declared secret_output=True below: their STDOUT is key material.
# `wg show all dump` prints the interface PRIVATE KEY as the second field of
# every interface line and each peer's PRESHARED KEY as the third field of
# every peer line -- exactly the two values wireguard.py strips before anything
# can travel. Every other sudo probe reads a version string; this is the first
# whose output is a secret.
SECRET_OUTPUT_PROBES = frozenset({WG_DUMP_ARGV})

# Endpoint schemes docker-py can actually dial. A configured socket_url or
# DOCKER_HOST outside this set is a misconfiguration, not a remote daemon, and
# must not report the docker capability as available.
SUPPORTED_DOCKER_SCHEMES = (
    "unix://",
    "http+unix://",
    "tcp://",
    "http://",
    "https://",
    "ssh://",
    "npipe://",
)

# Short, operator-friendly hint for each capability when it is unavailable.
# Used in both the startup banner and the info-level log emitted on initial
# probe / state flips. The deeper diagnostic (specific exception, missing
# binary, etc.) is in each probe method's debug-level log.
CAPABILITY_HINTS = {
    "smart_storage": "requires sudo smartctl",
    "raid_storage": "requires sudo mdadm",
    "ceph": "requires ceph CLI + client keyring",
    "docker": "requires docker group",
    "qemu": "requires libvirt group",
    "proxmox": "requires Proxmox VE host",
    "fail2ban": "requires sudo fail2ban-client",
    "wireguard": "requires sudo wg show all dump",
    "openvpn": (
        "requires management <path> unix + management-client-group <agent group> "
        "on each instance"
    ),
    "packages": "requires dpkg-query, rpm, apk, pacman, or synopkg",
    "zfs": "requires zfs permissions",
    "nvidia_gpu": "requires NVIDIA driver",
    "temperatures": "no accessible sensors",
    "fans": "no accessible sensors",
    "snmp": "requires net-snmp",
    "icmp_ping": (
        "requires net.ipv4.ping_group_range to include the agent's group, "
        "or a ping command it may run"
    ),
    "journald": "requires systemd-journal group",
    "systemd": "requires systemd init system",
    "cgroup": "no /sys/fs/cgroup hierarchy found",
    "disk_health": "requires WMI Storage namespace access",
    "software_inventory": "requires Uninstall registry key access",
    "windows_services": "requires Service Control Manager access",
    "windows_update": "requires the Windows Update registry keys and its COM API",
}

# What a capability of both systems takes on Windows, where it differs.
WINDOWS_CAPABILITY_HINTS = {
    "icmp_ping": "requires the Windows ping API (iphlpapi.dll) to open",
}


def _capability_hint(cap):
    if is_windows() and cap in WINDOWS_CAPABILITY_HINTS:
        return WINDOWS_CAPABILITY_HINTS[cap]
    return CAPABILITY_HINTS.get(cap)


# Banner group layout per OS. Each entry is (section title, [capability keys]).
LINUX_BANNER_GROUPS = [
    (
        "Core Metrics",
        [
            "cpu",
            "memory",
            "load_average",
            "io",
            "network",
            "partitions",
            "file_handles",
            "ports",
            "processes",
        ],
    ),
    ("Hardware Sensors", ["temperatures", "fans", "nvidia_gpu"]),
    ("Storage", ["smart_storage", "raid_storage", "zfs", "ceph"]),
    # cgroup sits next to systemd because it exists to gate the systemd
    # collector's per-unit resource metrics (kernel surface, not a sensor).
    ("Services", ["docker", "qemu", "proxmox", "systemd", "cgroup"]),
    ("Security", ["fail2ban", "packages"]),
    ("Networking", ["icmp_ping", "snmp", "wireguard", "openvpn"]),
    ("Logs", ["journald"]),
]

WINDOWS_BANNER_GROUPS = [
    # No load_average - Windows has no native equivalent and psutil's
    # CPU-sampling emulation drops to zero on idle systems, which is more
    # misleading than helpful. We omit the metric entirely on Windows.
    (
        "Core Metrics",
        [
            "cpu",
            "memory",
            "io",
            "network",
            "partitions",
            "file_handles",
            "ports",
            "processes",
        ],
    ),
    ("Hardware Sensors", ["temperatures", "fans", "nvidia_gpu"]),
    ("Storage", ["disk_health"]),
    ("Services", ["windows_services"]),
    ("Networking", ["icmp_ping"]),
    ("Inventory", ["software_inventory", "windows_update"]),
]


class PermissionProbe:
    """
    Probes system to detect available monitoring capabilities.
    Automatically re-probes periodically to detect permission changes.
    """

    # Capability keys whose feature the config enables, pushed by the agent
    # every tick (set_enabled_capabilities). Every capability is probed either
    # way -- the server's auto-detection reads a True probe of a feature the
    # operator has not enabled yet -- but a sudo probe sudo refused is retried
    # after REFUSAL_RETRY_INTERVAL only for an enabled feature (_can_run_sudo).
    # Class defaults so probes built with __new__ (tests) have them too.
    _enabled_capabilities: frozenset[str] = frozenset()
    # The capability _probe() is running, for the probe method to read.
    _current_capability: str | None = None

    def __init__(self):
        self.capabilities = {}
        # Maps capability name -> short reason string for the most recent
        # False result. Probe methods record their failure cause via
        # _set_reason(); _probe() captures it into this dict and clears it
        # when the capability flips back to True.
        self._capability_reasons = {}
        self._current_reason = None
        self._last_probe_time = 0
        self._last_gap_probe_time = 0
        # Per-capability gap re-probe backoff state: consecutive False counts
        # and the epoch before which a capability is not re-probed. Cleared by
        # every full probe (see GAP_PROBE_BACKOFF_BASE).
        self._gap_probe_failures = {}
        self._gap_probe_next_due = {}
        # Tracks an in-flight libvirt probe worker so a wedged libvirt stack
        # cannot leak one stuck thread per re-probe (see _can_access_libvirt).
        self._libvirt_probe_thread = None
        # Configured Docker socket_url (config["docker"]["socket_url"]), pushed in
        # by the agent each tick via set_docker_socket_url so _can_access_docker
        # probes the socket the collector will actually use, not a hardcoded path.
        # None until the first config arrives (startup probe uses DOCKER_HOST /
        # the default paths, which is correct for the systemd drop-in setup).
        self._docker_socket_url = None
        self._probe_all()

    def _set_reason(self, msg):
        """Called by probe methods on a False-return path to record why."""
        self._current_reason = msg

    def _probe(self, cap_name, probe_callable, *args):
        """Run a probe method and capture its failure reason if any.

        Probes run sequentially in _probe_all, so the single-slot
        _current_reason register is safe.
        """
        self._current_reason = None
        self._current_capability = cap_name
        result = probe_callable(*args)
        if result:
            self._capability_reasons.pop(cap_name, None)
        elif self._current_reason:
            self._capability_reasons[cap_name] = self._current_reason
        return result

    def _probe_all(self):
        """Probe all capabilities and cache results.

        Branches once on OS family. The Linux probe reports its existing
        capability set; the Windows probe reports a Windows-tailored set
        (D13 - the backend handles the different shape).
        """
        self._last_probe_time = time.time()
        # A full probe also satisfies the selective gap-probe clock: a
        # force_refresh / startup / SIGHUP full probe must not leave the next
        # tick re-probing the same caps (the gap branch reads this timer).
        self._last_gap_probe_time = self._last_probe_time
        # A full probe rechecks every capability, so any accumulated gap
        # backoff is stale; clearing it also makes force_refresh (SIGHUP,
        # recheck token) an immediate "probe everything now" as before.
        self._gap_probe_failures = {}
        self._gap_probe_next_due = {}
        old_capabilities = self.capabilities.copy()

        if is_windows():
            self.capabilities = self._build_windows_capabilities()
        else:
            self.capabilities = self._build_linux_capabilities()

        if not old_capabilities:
            # Initial probe: surface every unavailable capability at info level
            # so operators see WHY at default LOG_LEVEL. Format:
            #   Capability 'X' unavailable: <hint> (<probe-method reason>)
            for cap, available in self.capabilities.items():
                if available:
                    continue
                log(self._format_unavailable(cap, "unavailable"), "info")
        else:
            # Subsequent probes: log only state flips. Unavailability transitions
            # carry the same hint+reason payload as the initial probe.
            for cap, available in self.capabilities.items():
                if cap not in old_capabilities:
                    # Newly tracked capability (e.g. an agent upgrade added a
                    # probe key): no prior state to flip from, so don't log.
                    continue
                # Compare against the stored value, NOT `is None`: cgroup is
                # tri-state ("v1"/"v2"/None), so None is a legitimate prior value
                # and a None->"v2" mount is a real flip worth logging.
                if old_capabilities[cap] == available:
                    continue
                self._log_capability_flip(cap, available)

        return self.capabilities

    def _linux_probe_specs(self):
        """Single source of truth: capability name -> (probe_callable, args).

        Used by both the full build (_build_linux_capabilities) and the
        selective gap re-probe (_reprobe_capabilities), so the method<->capability
        mapping lives in exactly one place (no duplication).
        """
        return {
            # Core metrics - always available via /proc
            "cpu": (self._can_read, ("/proc/stat",)),
            "memory": (self._can_read, ("/proc/meminfo",)),
            "load_average": (self._can_read, ("/proc/loadavg",)),
            "io": (self._can_read, ("/proc/diskstats",)),
            "network": (self._can_read, ("/proc/net/dev",)),
            "partitions": (self._can_read, ("/proc/mounts",)),
            "file_handles": (self._can_read, ("/proc/sys/fs/file-nr",)),
            "ports": (self._can_read, ("/proc/net/tcp",)),
            # Processes - works but may have limited visibility
            "processes": (self._can_read, ("/proc/self/stat",)),
            # Hardware sensors - may or may not work without root
            "temperatures": (self._can_access_hwmon, ("temp",)),
            "fans": (self._can_access_hwmon, ("fan",)),
            # NVIDIA GPU
            "nvidia_gpu": (self._can_access_gpu, ()),
            # Storage requiring sudo
            "smart_storage": (self._can_run_sudo, ("smartctl", "--version")),
            "raid_storage": (self._can_run_sudo, ("mdadm", "--version")),
            # Ceph - light probe only (CLI present). Cluster reachability/auth is
            # reported per-cluster as runtime data by the collector, NOT gated
            # here: a cluster outage must show as a metric, not disable the
            # collector for the 5-minute reprobe window.
            "ceph": (self._can_run_ceph, ()),
            # Security - requires sudo
            "fail2ban": (self._can_run_sudo, ("fail2ban-client", "status")),
            # ZFS - doesn't need sudo but needs permissions or delegation
            "zfs": (self._can_run_zfs, ()),
            # Docker - needs docker group membership
            "docker": (self._can_access_docker, ()),
            # QEMU/libvirt - needs libvirt group membership
            "qemu": (self._can_access_libvirt, ()),
            # Proxmox VE - needs API access or local node
            "proxmox": (self._can_access_proxmox, ()),
            # Package listing - for security scanning
            "packages": (self._can_list_packages, ()),
            # SNMP polling - needs net-snmp CLI tools
            "snmp": (self._has_snmpget, ()),
            # The ping checks the server assigns (uptime_checks). Not "ping":
            # config["ping"] is the TCP timing of the server's regions.
            "icmp_ping": (self._can_send_ping, ()),
            # WireGuard - needs passwordless sudo for the netlink dump (#144).
            # The argv is IMPORTED from the collector, not re-spelled here: the
            # sudoers rule pins the full command line (no wildcard), so probing
            # anything shorter (e.g. `wg --version`) would report available on
            # a host where the real dump is denied. Its stdout is key material
            # and is never logged -- see SECRET_STDOUT_PROBES. INFORMATIONAL
            # ONLY: this capability never gates collection (see
            # collectors.CAPABILITY_GATE_EXEMPT), it exists so a host missing
            # the rule shows up as a pending capability with a hint instead of
            # a silent null.
            "wireguard": (
                partial(
                    self._can_run_sudo,
                    secret_output=True,
                    # The collector's deadline, not the shorter probe default:
                    # a hub whose dump legitimately takes 6s collects fine, and
                    # a stricter probe would report it as a PENDING capability
                    # forever while its data arrived normally.
                    timeout=WG_DUMP_TIMEOUT,
                ),
                WG_DUMP_ARGV,
            ),
            # OpenVPN - needs a readable management unix socket on at least one
            # instance (#145). Like wireguard this capability is INFORMATIONAL
            # ONLY (collectors.CAPABILITY_GATE_EXEMPT) -- it never gates
            # collection, because only the collector can tell a host with no
            # OpenVPN from one whose daemons expose no socket, and those are
            # opposite answers. The probe body lives in openvpn.py so it cannot
            # drift from the read it describes.
            "openvpn": (self._can_access_openvpn, ()),
            # Log monitoring - needs journald read access (systemd-journal group)
            "journald": (self._can_read_journal, ()),
            # systemd unit collection - needs systemd init + systemctl
            "systemd": (self._can_probe_systemd, ()),
            # cgroup hierarchy: "v1", "v2", or None (tri-state)
            "cgroup": (self._detect_cgroup_hierarchy, ()),
        }

    def _build_linux_capabilities(self):
        """Linux capability set: /proc, /sys, sudo, sockets, package managers."""
        return {
            name: self._probe(name, probe_callable, *args)
            for name, (probe_callable, args) in self._linux_probe_specs().items()
        }

    def _windows_probe_specs(self):
        """Probed Windows capabilities -> (probe_callable, args). The always-True
        core metrics are added separately in _build_windows_capabilities."""
        return {
            # Hardware sensors - psutil reports if any are exposed
            "temperatures": (self._can_query_psutil_sensors, ("temperatures",)),
            "fans": (self._can_query_psutil_sensors, ("fans",)),
            "nvidia_gpu": (self._can_access_gpu, ()),
            # Windows-native: WMI MSFT_PhysicalDisk + reliability counters
            "disk_health": (self._can_query_wmi_storage, ()),
            # Windows-native: registry Uninstall key (classic Win32 installed programs)
            "software_inventory": (self._can_read_uninstall_registry, ()),
            # Windows-native: Service Control Manager (the collector's own open)
            "windows_services": (self._can_list_services, ()),
            # The ping checks the server assigns (uptime_checks)
            "icmp_ping": (self._can_send_ping, ()),
            # Windows-native: the Windows Update reader's own registry and COM
            # reads (WIN.1)
            "windows_update": (self._can_read_windows_update, ()),
        }

    def _build_windows_capabilities(self):
        """Windows-tailored capability set (D13).

        Core metrics report True unconditionally - psutil works on Windows.
        Linux-only capabilities (raid_storage, zfs, fail2ban, proxmox, qemu,
        smart_storage via smartctl, packages via dpkg/rpm) are omitted: D13
        sends a Windows-shaped payload rather than Linux keys marked N/A.
        Windows-native entries: disk_health (WMI Storage), software_inventory
        (registry Uninstall key), windows_services (Service Control Manager),
        windows_update (the Windows Update reader's registry and COM reads).
        icmp_ping is on both, sent through the IP Helper API here.
        """
        # Core metrics - psutil handles these cross-platform.
        # load_average is intentionally absent: Windows has no equivalent
        # (no D-state, no real load avg in the kernel), and psutil's
        # emulation samples CPU activity only and reads zero on idle
        # systems. Omit rather than ship misleading data (D13 - send a
        # Windows-shaped payload rather than Linux keys marked N/A).
        capabilities = {
            "cpu": True,
            "memory": True,
            "io": True,
            "network": True,
            "partitions": True,
            "file_handles": True,
            "ports": True,
            "processes": True,
        }
        for name, (probe_callable, args) in self._windows_probe_specs().items():
            capabilities[name] = self._probe(name, probe_callable, *args)
        return capabilities

    def _probe_specs(self):
        """OS-appropriate {capability: (probe_callable, args)} map for selective
        re-probing. Mirrors whichever set _probe_all built."""
        return (
            self._windows_probe_specs() if is_windows() else self._linux_probe_specs()
        )

    def _format_unavailable(self, cap, verb):
        """Build the operator-facing log line for an unavailable capability."""
        msg = f"Capability '{cap}' {verb}"
        hint = _capability_hint(cap)
        if hint:
            msg += f": {hint}"
        reason = self._capability_reasons.get(cap)
        if reason:
            # A reason can quote OS text (a com_error's localized message, a
            # "DLL load failed" ImportError), and this line is print()ed at
            # startup: on a Windows service's ANSI-code-page stdout a character
            # it cannot encode raised UnicodeEncodeError out of Agent.__init__.
            # log_safe() escapes non-ASCII and collapses control characters.
            msg += f" ({log_safe(reason)})"
        return msg

    def _log_capability_flip(self, name, available):
        """Emit the info-level state-flip log shared by the full probe and the
        selective gap probe (single source of the wording/level).

        Keys on truthiness, so a tri-state value change between two truthy states
        (cgroup 'v1'->'v2') logs "now AVAILABLE" rather than the more precise
        "changed v1->v2". Cosmetic only, and the trigger (a live cgroup hierarchy
        switch) needs a remount/reboot that restarts the agent anyway.
        """
        if available:
            log(f"Capability '{name}' is now AVAILABLE", "info")
        else:
            log(self._format_unavailable(name, "is now UNAVAILABLE"), "info")

    def _reprobe_capabilities(self, only):
        """Re-probe only the named capabilities (cheap selective gap probe).

        Logs state flips at info level (same payload as the full probe) and
        returns True if any of the named capabilities flipped. Names not in the
        OS probe spec are ignored. A capability that keeps probing False backs
        off exponentially (GAP_PROBE_BACKOFF_BASE, capped at
        GAP_PROBE_BACKOFF_MAX) so a permanently-missing one stops costing a
        subprocess spawn on every tick; a True result clears its backoff.
        """
        specs = self._probe_specs()
        flipped = False
        # monotonic, not time.time(): a backward NTP step would otherwise
        # suppress every gap probe until the wall clock catches back up
        # (the TTLCache lesson, applied here).
        now = time.monotonic()
        # getattr like _libvirt_probe_thread: tests build probes via __new__,
        # bypassing __init__, so the backoff dicts may not exist yet.
        next_due = getattr(self, "_gap_probe_next_due", None)
        if next_due is None:
            next_due = self._gap_probe_next_due = {}
        gap_failures = getattr(self, "_gap_probe_failures", None)
        if gap_failures is None:
            gap_failures = self._gap_probe_failures = {}
        for name in only:
            spec = specs.get(name)
            if spec is None:
                continue
            if now < next_due.get(name, 0):
                continue  # still backing off from consecutive False probes
            probe_callable, args = spec
            old_value = self.capabilities.get(name)
            new_value = self._probe(name, probe_callable, *args)
            self.capabilities[name] = new_value
            if new_value:
                gap_failures.pop(name, None)
                next_due.pop(name, None)
            else:
                failures = gap_failures.get(name, 0) + 1
                gap_failures[name] = failures
                next_due[name] = now + min(
                    GAP_PROBE_BACKOFF_BASE * (2 ** (failures - 1)),
                    GAP_PROBE_BACKOFF_MAX,
                )
            if old_value != new_value:
                flipped = True
                self._log_capability_flip(name, new_value)
        return flipped

    def refresh_due(self, gap_capabilities=(), gap_interval: float = 0):
        """Run timed re-probes; return True if any capability flipped.

        - Full probe of every capability every REPROBE_INTERVAL (regressions and
          newly-relevant capabilities).
        - Otherwise a cheap selective re-probe of *gap_capabilities* (the
          enabled-but-missing set) every *gap_interval* seconds. gap_interval=0
          means "every call"; an empty gap set is a no-op.

        The gap probe is what makes a late-arriving capability (libvirtd coming
        up, sudoers granted) appear within ~GAP_PROBE_BACKOFF_MAX (2 minutes)
        worst case instead of waiting for the 5-minute full-probe cycle. An
        operator who does not want to wait has the recheck token and SIGHUP:
        either forces a full probe at the start of the next tick.
        """
        now = time.time()
        if now - self._last_probe_time >= REPROBE_INTERVAL:
            log("Re-probing capabilities...", "debug")
            old = self.capabilities.copy()
            self._probe_all()  # also resets _last_gap_probe_time
            return old != self.capabilities
        if gap_capabilities and now - self._last_gap_probe_time >= gap_interval:
            self._last_gap_probe_time = now
            return self._reprobe_capabilities(gap_capabilities)
        return False

    def force_refresh(self):
        """Force an immediate re-probe of capabilities.

        SIGHUP and the dashboard's recheck are the operator asking for a real
        answer, so the sudo calls sudo refused earlier are sent again too.
        """
        log("Force re-probing capabilities...", "info")
        sudo_refusals.reset()
        self._probe_all()
        return self.capabilities

    def set_enabled_capabilities(self, names):
        """Record the capability keys whose feature the config enables.

        Decides only how a refused sudo probe is retried (see
        _enabled_capabilities): probing itself never depends on it.
        """
        self._enabled_capabilities = frozenset(names)

    def _can_read(self, path):
        """Check if a file/directory is readable."""
        try:
            exists = os.path.exists(path)
            if not exists:
                log(f"_can_read: '{path}' does not exist", "debug")
                self._set_reason(f"{path} does not exist")
                return False

            readable = os.access(path, os.R_OK)
            log(
                f"_can_read: '{path}' -> {'READABLE' if readable else 'NOT READABLE'}",
                "debug",
            )
            if not readable:
                self._set_reason(f"{path} is not readable")
            return readable
        except Exception as e:
            log(f"_can_read: '{path}' exception: {type(e).__name__}: {e}", "debug")
            self._set_reason(f"{path}: {type(e).__name__}: {e}")
            return False

    def _can_run_sudo(
        self, cmd, *args, secret_output=False, timeout=SUDO_PROBE_TIMEOUT
    ):
        """
        Check if we can run a command with sudo non-interactively.
        Uses sudo -n which fails immediately if password is required.

        Through sudo_refusals.run_checked: the command is run only once the
        account question (`sudo -n -v`, or `sudo -n -l` for an admin-group
        member) lets it use sudo without a password and `sudo -n -l <command>`
        lists it, and a call sudo refused is not sent again -- not even after
        a restart -- until the sudo policy fingerprint changes, a recheck
        (force_refresh), or -- for a capability whose feature is enabled --
        REFUSAL_RETRY_INTERVAL. On Debian/Ubuntu (stock `Defaults
        mail_badpass`) every refusal mails root, and these probes run every
        one to five minutes. A refusal recalled without a call keeps its
        reason, so the dashboard still names the missing rule.

        secret_output=True is for a command whose STDOUT is key material (today
        only `wg show all dump`, see SECRET_OUTPUT_PROBES). It changes two
        things, both for the same reason -- the probe needs a verdict, not the
        data:

        - stdout goes to DEVNULL, so the secret never enters the agent's memory
          and cannot reach the debug log. env.log_level() is "debug" for the
          whole of --dry-run, the command the README tells operators to run and
          paste into a support ticket, and a LOG_LEVEL=debug host would have
          written the key to its journal every full probe.
        - stderr the COMMAND itself wrote fails the probe, not just a non-zero
          exit. `wg` exits 0 while printing "Unable to access interface X:
          Operation not permitted" for interfaces it can enumerate but not
          read; the collector turns that partial view into null, so a probe
          keyed on the exit status alone would advertise the capability as
          AVAILABLE on a host whose every tick ships null -- the exact "granted
          capability with no data behind it" confusion this probe exists to
          remove. sudo's OWN diagnostics are split off first (a warning like
          "sudo: unable to resolve host" accompanies a perfectly good run),
          using the collector's own classifier so the two cannot disagree.
        """
        cmd_path = shutil.which(cmd)
        full_cmd_str = " ".join(["sudo", "-n", cmd, *args])

        if not cmd_path:
            log(f"_can_run_sudo: '{cmd}' not found in PATH", "debug")
            self._set_reason(f"{cmd} not found in PATH")
            return False

        log(f"_can_run_sudo: '{cmd}' found at {cmd_path}", "debug")
        # run_checked may answer from a remembered refusal, asking sudo nothing.
        log(f"_can_run_sudo: checking '{full_cmd_str}'", "debug")

        retry_interval = (
            sudo_refusals.REFUSAL_RETRY_INTERVAL
            if self._current_capability in self._enabled_capabilities
            else None
        )
        try:
            result, refusal = sudo_refusals.run_checked(
                [cmd, *args],
                timeout=timeout,
                retry_interval=retry_interval,
                stdout=subprocess.DEVNULL if secret_output else subprocess.PIPE,
            )
            if refusal is not None:
                log(f"_can_run_sudo: '{cmd}' -> UNAVAILABLE ({refusal})", "debug")
                self._set_reason(refusal)
                return False
            stdout = (
                ""
                if secret_output
                else result.stdout.decode("utf-8", errors="ignore").strip()
            )
            stderr = result.stderr.decode("utf-8", errors="ignore").strip()

            log(f"_can_run_sudo: '{cmd}' returned code {result.returncode}", "debug")
            if stdout:
                log(
                    f"_can_run_sudo: '{cmd}' stdout: {stdout[:DEBUG_OUTPUT_LIMIT]}",
                    "debug",
                )
            if stderr:
                log(
                    f"_can_run_sudo: '{cmd}' stderr: {stderr[:DEBUG_OUTPUT_LIMIT]}",
                    "debug",
                )

            success = result.returncode == 0
            command_stderr = ""
            if success and secret_output:
                # Same rule the collector applies: only what the COMMAND wrote
                # counts against it, never sudo's own chatter.
                command_stderr, _ = split_sudo_stderr(stderr)
                if command_stderr:
                    success = False
            log(
                f"_can_run_sudo: '{cmd}' -> {'AVAILABLE' if success else 'UNAVAILABLE'}",
                "debug",
            )
            if not success:
                # Prefer what the command said over sudo's wrapper noise: on a
                # partial read that IS the reason, and it is what the dashboard
                # shows the operator.
                said = command_stderr or stderr
                detail = (
                    said.splitlines()[0] if said else f"returncode {result.returncode}"
                )
                self._set_reason(f"sudo -n {cmd}: {detail}")
            return success
        except subprocess.TimeoutExpired as e:
            # The deadline that expired: a question to sudo gets a shorter one
            # than the command (sudo_refusals.QUESTION_TIMEOUT).
            log(f"_can_run_sudo: '{cmd}' timed out after {e.timeout}s", "debug")
            self._set_reason(f"sudo -n {cmd} timed out after {e.timeout}s")
            return False
        except Exception as e:
            log(f"_can_run_sudo: '{cmd}' exception: {type(e).__name__}: {e}", "debug")
            self._set_reason(f"sudo -n {cmd}: {type(e).__name__}: {e}")
            return False

    def _can_run_ceph(self):
        """Light probe: is the ceph CLI present?

        Intentionally does NOT run `ceph status`. A capability that flips False
        on a transient cluster/auth/network failure would skip the whole
        collector for the reprobe window (collectors.py gates on it), blinding
        Ceph monitoring exactly when the cluster breaks. Per-cluster keyring
        readability and reachability are reported by the collector as runtime
        data instead.
        """
        if shutil.which("ceph"):
            log("_can_run_ceph: 'ceph' found in PATH", "debug")
            return True
        log("_can_run_ceph: 'ceph' not found in PATH", "debug")
        self._set_reason("ceph not found in PATH")
        return False

    def _can_access_hwmon(self, sensor):
        """Check whether a hwmon sensor of one kind is readable.

        sensor is the file prefix the collector's psutil call reads: "temp"
        for temperatures (psutil.sensors_temperatures), "fan" for fans
        (psutil.sensors_fans). Both read <sensor>N_input under
        /sys/class/hwmon/<device>/ and, on kernels with the intermediate
        directory (CentOS, psutil issue 971), under <device>/device/:
        temperatures always, fans only when no <device>/ lists a fan*_* file
        at all, as psutil 7 does. With no temp*_* file in either, psutil reads
        the thermal zones (_can_access_thermal_zones), and so does the probe. The fans capability used to be probed
        through temperature inputs, so a host with readable fans and no
        readable temperature lost its fans collector (#237). os.access only:
        no sensor is read here.
        """
        hwmon_path = "/sys/class/hwmon"
        log(f"_can_access_hwmon({sensor}): checking {hwmon_path}", "debug")

        if not os.path.exists(hwmon_path):
            log(f"_can_access_hwmon: {hwmon_path} does not exist", "debug")
            if sensor == "temp" and self._can_access_thermal_zones():
                return True
            self._set_reason(f"{hwmon_path} does not exist")
            return False

        try:
            devices = os.listdir(hwmon_path)
        except Exception as e:
            log(f"_can_access_hwmon: exception: {type(e).__name__}: {e}", "debug")
            self._set_reason(f"{hwmon_path}: {type(e).__name__}: {e}")
            return False
        log(
            f"_can_access_hwmon: found {len(devices)} hwmon devices: {devices}",
            "debug",
        )

        device_paths = [os.path.join(hwmon_path, d) for d in devices]
        listed = [(p, self._hwmon_listing(p)) for p in device_paths]
        top_level_any = any(
            n.startswith(sensor) and "_" in n for _, names in listed for n in names
        )
        nested = []
        if sensor == "temp" or not top_level_any:
            nested = [
                (n, self._hwmon_listing(n))
                for n in (os.path.join(p, "device") for p in device_paths)
            ]

        for directory, names in listed + nested:
            if self._hwmon_has_readable(directory, names, sensor):
                log(
                    f"_can_access_hwmon: -> AVAILABLE (found readable {sensor} sensor)",
                    "debug",
                )
                return True

        if (
            sensor == "temp"
            and not any(
                n.startswith("temp") and "_" in n
                for _, names in listed + nested
                for n in names
            )
            and self._can_access_thermal_zones()
        ):
            return True

        log(
            f"_can_access_hwmon: -> UNAVAILABLE (no readable {sensor} sensor)",
            "debug",
        )
        self._set_reason(f"no readable {sensor}*_input under {hwmon_path}")
        return False

    def _can_access_thermal_zones(self):
        """Whether a thermal zone is readable: what psutil's
        sensors_temperatures reads, `temp` and `type` in each
        /sys/class/thermal/thermal_zone*, on a machine whose hwmon lists no
        temperature (many ARM boards, #442)."""
        root = "/sys/class/thermal"
        for zone in self._hwmon_listing(root):
            if zone.startswith("thermal_zone") and all(
                os.access(os.path.join(root, zone, name), os.R_OK)
                for name in ("temp", "type")
            ):
                log(f"_can_access_hwmon: -> AVAILABLE ({root}/{zone})", "debug")
                return True
        return False

    @staticmethod
    def _hwmon_listing(directory):
        """The names in directory, or [] when it cannot be listed."""
        try:
            return os.listdir(directory)
        except Exception as e:
            # A device with no device/ subdirectory lands here too.
            log(
                f"_can_access_hwmon: cannot list {directory}: {type(e).__name__}: {e}",
                "debug",
            )
            return []

    @staticmethod
    def _hwmon_has_readable(directory, names, sensor):
        """True when names (directory's listing) hold a readable <sensor>N_input."""
        inputs = [n for n in names if n.startswith(sensor) and n.endswith("_input")]
        log(
            f"_can_access_hwmon: {directory} has {len(inputs)} {sensor} inputs",
            "debug",
        )
        for name in inputs:
            path = os.path.join(directory, name)
            readable = os.access(path, os.R_OK)
            log(
                f"_can_access_hwmon: {path} -> {'READABLE' if readable else 'NOT READABLE'}",
                "debug",
            )
            if readable:
                return True
        return False

    def _can_access_gpu(self):
        """Check if NVIDIA GPU is available via pynvml."""
        try:
            import pynvml
        except ImportError:
            log("_can_access_gpu: pynvml not installed", "debug")
            self._set_reason("pynvml not installed")
            return False

        try:
            pynvml.nvmlInit()
        except Exception as e:
            log(f"_can_access_gpu: nvmlInit failed: {e}", "debug")
            self._set_reason(f"nvmlInit failed: {e}")
            return False

        try:
            count = pynvml.nvmlDeviceGetCount()
            available = count > 0
            log(
                f"_can_access_gpu: found {count} GPU(s) -> "
                f"{'AVAILABLE' if available else 'UNAVAILABLE'}",
                "debug",
            )
            if not available:
                self._set_reason("0 GPUs detected")
            return available
        except Exception as e:
            log(f"_can_access_gpu: exception: {type(e).__name__}: {e}", "debug")
            self._set_reason(f"{type(e).__name__}: {e}")
            return False
        finally:
            try:
                pynvml.nvmlShutdown()
            except Exception as e:
                # The answer above stands: a driver that fails to close its
                # session does not end the probe, nor the agent.
                log(f"_can_access_gpu: nvmlShutdown failed: {e}", "debug")

    def _can_run_zfs(self):
        """Check if zpool commands work."""
        zpool_path = shutil.which("zpool")
        if not zpool_path:
            log("_can_run_zfs: 'zpool' not found in PATH", "debug")
            self._set_reason("zpool not found in PATH")
            return False

        log(f"_can_run_zfs: 'zpool' found at {zpool_path}", "debug")
        log("_can_run_zfs: running 'zpool list -H'", "debug")

        try:
            # Try running zpool list - doesn't need sudo on properly configured systems
            result = subprocess.run(
                ["zpool", "list", "-H"],
                capture_output=True,
                timeout=5,
                env=get_clean_env(),
            )
            stdout = result.stdout.decode("utf-8", errors="ignore").strip()
            stderr = result.stderr.decode("utf-8", errors="ignore").strip()

            log(f"_can_run_zfs: returned code {result.returncode}", "debug")
            if stdout:
                log(f"_can_run_zfs: stdout: {stdout[:DEBUG_OUTPUT_LIMIT]}", "debug")
            if stderr:
                log(f"_can_run_zfs: stderr: {stderr[:DEBUG_OUTPUT_LIMIT]}", "debug")

            # Return code 0 means success, even if no pools exist
            # Return code 1 with "no pools available" is also OK (ZFS works, just no pools)
            if result.returncode == 0:
                log("_can_run_zfs: -> AVAILABLE (returncode 0)", "debug")
                return True
            if "no pools available" in stderr.lower():
                log("_can_run_zfs: -> AVAILABLE (no pools but ZFS works)", "debug")
                return True

            log("_can_run_zfs: -> UNAVAILABLE", "debug")
            detail = (
                stderr.splitlines()[0] if stderr else f"returncode {result.returncode}"
            )
            self._set_reason(f"zpool list: {detail}")
            return False
        except subprocess.TimeoutExpired:
            log("_can_run_zfs: timed out after 5s", "debug")
            self._set_reason("zpool list timed out after 5s")
            return False
        except Exception as e:
            log(f"_can_run_zfs: exception: {type(e).__name__}: {e}", "debug")
            self._set_reason(f"zpool list: {type(e).__name__}: {e}")
            return False

    def set_docker_socket_url(self, socket_url):
        """Record the configured Docker socket_url (config["docker"]["socket_url"])
        so _can_access_docker probes the socket the collector will actually use.
        Called from the agent's config-driven refresh each tick; a value change
        is picked up by the next (gap or full) re-probe."""
        self._docker_socket_url = socket_url

    @staticmethod
    def _docker_socket_from_url(url, source):
        """Filesystem path of a Docker endpoint URL, and where it came from.

        Read by docker.unix_socket_path, the collector's own reading (#331):
        'unix:///path' -> /path, and 'unix://var/run/docker.sock' -> the
        absolute /var//run/docker.sock docker-py opens, never a path relative
        to the working directory. A tcp:// / npipe:// / ssh:// endpoint has
        no local socket file, so path is None (no os.access check applies --
        the collector's own connect will surface a real failure as runtime
        data, like the Ceph light probe). Raises DockerException for an
        endpoint docker-py refuses."""
        return unix_socket_path(url), source

    def _resolve_docker_socket(self):
        """(path, source) for the socket get_docker_client would talk to.

        Mirrors the collector's resolution order: configured socket_url ->
        DOCKER_HOST (what docker.from_env() reads) -> /var/run/docker.sock ->
        $XDG_RUNTIME_DIR/docker.sock (rootless). path is None for a non-unix
        endpoint. This replaces the old hardcoded /var/run/docker.sock, which
        made a reachable rootless / relocated socket look permanently
        unavailable (same fix as _can_access_libvirt: probe what the collector
        uses, not a guessed path)."""
        if self._docker_socket_url:
            return self._docker_socket_from_url(
                self._docker_socket_url, "configured socket_url"
            )
        docker_host = os.environ.get("DOCKER_HOST")
        if docker_host:
            return self._docker_socket_from_url(docker_host, "DOCKER_HOST")
        default_socket = "/var/run/docker.sock"
        if os.path.exists(default_socket):
            return default_socket, "default socket"
        xdg = os.environ.get("XDG_RUNTIME_DIR")
        if xdg:
            # POSIX join on purpose (see docker.rootless_socket_url): a unix
            # socket path is always POSIX, and ntpath.join would yield
            # "/run/user/1000\\docker.sock" when the suite runs on Windows.
            return f"{xdg.rstrip('/')}/docker.sock", "XDG_RUNTIME_DIR (rootless)"
        return default_socket, "default socket"

    def _can_access_docker(self):
        """Check whether the Docker socket the collector would use is accessible.

        Resolves the socket the same way get_docker_client does and reports the
        path it actually tried, so an operator who relocated the socket (rootless
        DOCKER_HOST, a configured socket_url) sees the real reason instead of a
        misleading '/var/run/docker.sock does not exist'."""
        # Validate the SCHEME first: a non-file endpoint is assumed reachable
        # below, so a typo or a malformed backend value would otherwise
        # report the capability available on a host with no Docker at all.
        # Kept narrower than docker-py, which also dials a bare "host:port".
        if self._docker_socket_url:
            endpoint, source = self._docker_socket_url, "configured socket_url"
        else:
            endpoint, source = os.environ.get("DOCKER_HOST"), "DOCKER_HOST"
        # The scheme in any case, blanks around the value ignored, as docker-py
        # reads both (#441).
        scheme = str(endpoint).strip().lower()
        if endpoint and not scheme.startswith(SUPPORTED_DOCKER_SCHEMES):
            # The value is never quoted, here or in the log: a typo can carry
            # user:password in a shape no redaction recognises
            # ("tcp:/user:secret@host"), and the reason is shipped.
            log(f"_can_access_docker: unsupported endpoint from {source}", "debug")
            self._set_reason(
                f"unsupported Docker endpoint scheme (from {source}); expected one of "
                + ", ".join(SUPPORTED_DOCKER_SCHEMES)
            )
            return False
        try:
            path, source = self._resolve_docker_socket()
        except Exception as e:
            # The collector's DockerClient refuses it the same way. Any
            # exception: parse_host raises ValueError too (a port that is not
            # a number, a broken IPv6 address), and nothing above a probe
            # catches one, so escaping it would end the agent on every
            # re-probe of a server-pushed URL. The URL and the message (which
            # quotes it) stay out of the reason, which is shipped, and out of
            # the log: a refused URL can carry a password.
            log(
                f"_can_access_docker: docker-py refuses the endpoint from {source}"
                f" ({type(e).__name__})",
                "debug",
            )
            self._set_reason(
                f"Docker endpoint (from {source}) is not one docker-py can open"
            )
            return False
        if path is None:
            # A non-file endpoint (tcp:// / npipe:// / ssh://). We cannot
            # os.access it, and we deliberately do NOT open a connection here:
            # the Ceph probe sets the precedent that a transient network failure
            # must not disable a collector for a whole reprobe window. So assume
            # reachable and let the collector report a real connect failure as
            # runtime data.
            log(
                f"_can_access_docker: {source} is not a unix socket; assuming reachable",
                "debug",
            )
            return True

        # A path holding an @ is an address written after unix://: not quoted.
        shown = "the socket" if "@" in path else path
        log(f"_can_access_docker: checking {shown} (from {source})", "debug")
        if not os.path.exists(path):
            log(f"_can_access_docker: {shown} does not exist", "debug")
            self._set_reason(f"{shown} does not exist (from {source})")
            return False

        readable = os.access(path, os.R_OK)
        writable = os.access(path, os.W_OK)
        accessible = readable and writable

        log(f"_can_access_docker: readable={readable}, writable={writable}", "debug")
        log(
            f"_can_access_docker: -> {'AVAILABLE' if accessible else 'UNAVAILABLE'}",
            "debug",
        )
        if not accessible:
            self._set_reason(
                f"{shown} not accessible (readable={readable}, writable={writable})"
            )
        return accessible

    def _can_access_openvpn(self):
        """Probe whether ANY OpenVPN management socket answers this agent.

        Delegates to openvpn.probe_management_access, which connects to each
        discovered socket and reads the daemon's unsolicited greeting without
        sending a command. Deliberately NOT an os.access() check: the socket is
        created mode 0777, so os.access passes for every user on the box and
        would report this capability available on hosts where every read is
        refused. See that function for the measurements behind it.
        """
        available, reason = probe_management_access()
        detail = "AVAILABLE" if available else f"UNAVAILABLE ({reason})"
        log(f"_can_access_openvpn: -> {detail}", "debug")
        if not available:
            self._set_reason(reason)
        return available

    def _can_read_journal(self):
        """Probe journald read access the way the log collector reads it: a
        trivial `journalctl -n 0`. True means the agent (which runs as the
        unprivileged fivenines user) can actually read the journal - in practice
        that requires systemd-journal group membership. Mirroring the real read
        avoids guessing about file modes or persistent-vs-volatile storage."""
        journalctl = shutil.which("journalctl")
        if not journalctl:
            log("_can_read_journal: journalctl not found", "debug")
            self._set_reason("journalctl not found in PATH")
            return False
        try:
            result = subprocess.run(
                [journalctl, "-n", "0", "--quiet"],
                capture_output=True,
                timeout=5,
                env=get_clean_env(),
            )
        except subprocess.TimeoutExpired:
            log("_can_read_journal: journalctl timed out", "debug")
            self._set_reason("journalctl timed out")
            return False
        except Exception as e:
            log(f"_can_read_journal: {type(e).__name__}: {e}", "debug")
            self._set_reason(f"{type(e).__name__}: {e}")
            return False
        ok = result.returncode == 0
        log(
            f"_can_read_journal: rc={result.returncode} -> {'OK' if ok else 'NO'}",
            "debug",
        )
        if not ok:
            self._set_reason("journalctl non-zero exit (systemd-journal group?)")
        return ok

    def _can_access_libvirt(self):
        """Probe QEMU/libvirt the way the collector connects: attempt
        libvirt.openReadOnly(DEFAULT_LIBVIRT_URI).

        This mirrors the collector's URI and read-only open (not its
        LIBVIRT_AUTOSTART guard, which only matters for /session), so True
        means the collector can actually connect - no guessing about socket
        paths or permission bits, which had diverged from the collector
        (os.access(R_OK) vs the read-only connect) and missed the
        modular-daemon socket layout (virtqemud/virtproxyd).

        The connection runs in a worker thread with a hard timeout: a wedged
        libvirt stack can block indefinitely, and this probe runs synchronously
        in the agent's main collection loop, so an unbounded call would stall
        ALL metrics, not just QEMU.
        """
        try:
            import libvirt
        except ImportError as e:
            log(f"_can_access_libvirt: libvirt module not importable: {e}", "debug")
            self._set_reason("libvirt module not available")
            return False

        # Single-flight: refresh_due re-probes a pending qemu capability every
        # tick, so if a previous openReadOnly is still hung past its timeout,
        # don't spawn another worker on top of it. This caps leaked threads at
        # one for a genuinely wedged libvirt stack instead of one per tick.
        prev = getattr(self, "_libvirt_probe_thread", None)
        if prev is not None and prev.is_alive():
            log("_can_access_libvirt: previous probe still running; skipping", "debug")
            self._set_reason("libvirt probe still running (previous attempt hung)")
            return False

        def attempt():
            """None when libvirt answers, else the reason it did not."""
            conn = None
            try:
                # The collector's own default, pinned against its URI
                # allowlist in tests (agent #142). If this ever becomes
                # configurable (the set_docker_socket_url precedent), route
                # the value through qemu.libvirt_uri_rejection and the
                # LIBVIRT_AUTOSTART guard here too.
                conn = libvirt.openReadOnly(DEFAULT_LIBVIRT_URI)
                return None if conn is not None else "openReadOnly returned None"
            except Exception as e:
                return f"{type(e).__name__}: {e}"
            finally:
                if conn is not None:
                    try:
                        conn.close()
                    except Exception:
                        pass  # nosec B110  # best-effort close once the probe has its answer

        try:
            reason = call_bounded(attempt, LIBVIRT_PROBE_TIMEOUT, name="libvirt-probe")
        except WorkerTimeout as stalled:
            self._libvirt_probe_thread = stalled.worker
            log("_can_access_libvirt: probe timed out", "debug")
            self._set_reason("libvirt probe timed out")
            return False
        self._libvirt_probe_thread = None
        if reason is None:
            log("_can_access_libvirt: -> AVAILABLE (openReadOnly)", "debug")
            return True
        log(f"_can_access_libvirt: -> UNAVAILABLE ({reason})", "debug")
        self._set_reason(reason)
        return False

    def _can_access_proxmox(self):
        """Check if Proxmox VE is accessible (local node detection)."""
        # Check if this is a Proxmox node by looking for /etc/pve
        # The API access will be configured separately via credentials
        if os.path.exists("/etc/pve") and os.path.isdir("/etc/pve"):
            return True
        # Also check for pvesh command (Proxmox shell)
        if shutil.which("pvesh"):
            return True
        self._set_reason("/etc/pve missing and pvesh not in PATH")
        return False

    def _can_send_ping(self):
        """Check that this account can send a ping, by the way a check would
        (icmp.py): the kernel's unprivileged socket, else the ping command,
        which is run on loopback, since its privilege can be taken away."""
        refusal = ping_refusal()
        if refusal is not None:
            self._set_reason(refusal)
        return refusal is None

    def _has_snmpget(self):
        """Check if net-snmp CLI tools are available."""
        found = shutil.which("snmpget") is not None
        log(
            "_has_snmpget: {}".format("found" if found else "not found"),
            "debug",
        )
        if not found:
            self._set_reason("snmpget not found in PATH")
        return found

    def _can_list_packages(self):
        """Check if a supported package manager is available."""
        for cmd in ("dpkg-query", "rpm", "apk", "pacman", "synopkg"):
            if shutil.which(cmd):
                log(f"_can_list_packages: found '{cmd}'", "debug")
                return True
        log("_can_list_packages: no supported package manager found", "debug")
        self._set_reason(
            "no supported package manager (dpkg-query, rpm, apk, pacman, synopkg)"
        )
        return False

    def _can_probe_systemd(self):
        """Check if systemd is the active init system and systemctl is usable.

        Returns True only when:
          * /run/systemd/system exists (systemd booted this host)
          * systemctl is in PATH and `systemctl --version` exits cleanly
        Returns False on Alpine (OpenRC), bare containers without their own
        systemd, and macOS dev environments.
        """
        if not os.path.isdir("/run/systemd/system"):
            log("_can_probe_systemd: /run/systemd/system not present", "debug")
            self._set_reason("/run/systemd/system not present")
            return False
        if not shutil.which("systemctl"):
            log("_can_probe_systemd: systemctl not in PATH", "debug")
            self._set_reason("systemctl not in PATH")
            return False
        try:
            result = subprocess.run(
                ["systemctl", "--version"],
                capture_output=True,
                timeout=5,
                env=get_clean_env(),
            )
        except (subprocess.TimeoutExpired, OSError) as e:
            log(f"_can_probe_systemd: systemctl --version failed: {e}", "debug")
            self._set_reason(f"systemctl --version failed: {type(e).__name__}: {e}")
            return False
        if result.returncode != 0:
            log("_can_probe_systemd: systemctl --version returned non-zero", "debug")
            self._set_reason(f"systemctl --version returned exit {result.returncode}")
            return False
        log("_can_probe_systemd: -> AVAILABLE", "debug")
        return True

    def _detect_cgroup_hierarchy(self):
        """Detect cgroup hierarchy version. Returns 'v1', 'v2', or None.

        Delegates to cgroup.detect_hierarchy_uncached() -- the same decision
        the collector caches -- so the probe and the collector can never
        disagree on what the hierarchy is (the agent uses a probe-value flip
        as the trigger to refresh the collector's cache). Works whether or not
        systemd is installed (some hosts run cgroups without systemd).
        """
        from fivenines_agent.cgroup import detect_hierarchy_uncached

        hierarchy = detect_hierarchy_uncached()
        if hierarchy is None:
            log("_detect_cgroup_hierarchy: no cgroup hierarchy found", "debug")
            self._set_reason("no cgroup hierarchy found at /sys/fs/cgroup")
        else:
            log(f"_detect_cgroup_hierarchy: -> {hierarchy}", "debug")
        return hierarchy

    def _can_query_psutil_sensors(self, kind):
        """Probe psutil hardware-sensor support on Windows.

        kind is 'temperatures' or 'fans'. psutil docs list these as Linux/FreeBSD
        only - on Windows the attribute typically does not exist or returns
        empty. Treat 'method exists and returns at least one sensor' as True.
        """
        attr = f"sensors_{kind}"
        try:
            method = getattr(psutil, attr)
        except AttributeError as e:
            self._set_reason(f"psutil.{attr} unavailable: {e}")
            return False
        try:
            data = method()
        except (OSError, NotImplementedError) as e:
            self._set_reason(f"psutil.{attr} call failed: {e}")
            return False
        if data:
            return True
        self._set_reason(f"psutil.{attr} reported no sensors")
        return False

    def _can_query_wmi_storage(self):
        """Probe whether WMI Storage namespace queries are likely to work.

        Light check: the wmi package must import (pywin32 + wmi installed).
        The actual disk-health collector runs subprocess-isolated and handles
        WMI runtime errors there (D11). Hung/wedged WMI is the collector's
        problem, not the probe's.
        """
        try:
            import wmi  # type: ignore[import-not-found]  # noqa: F401
        except ImportError as e:
            self._set_reason(f"wmi package not installed: {e}")
            return False
        except Exception as e:
            # wmi connects to WMI when it is imported (GetObject("winmgmts:")
            # at module level), so a disabled service or a broken repository
            # raises pywintypes.com_error here, not ImportError. Nothing above
            # this probe catches it: escaping, it crashed Agent.__init__ on
            # every start of the service.
            self._set_reason(f"WMI unavailable: {type(e).__name__}: {e}")
            return False
        return True

    def _can_read_uninstall_registry(self):
        """Probe whether the Windows Uninstall registry key opens read-only."""
        try:
            import winreg  # type: ignore[import-not-found]
        except ImportError as e:
            self._set_reason(f"winreg unavailable: {e}")
            return False
        try:
            key = winreg.OpenKey(  # type: ignore[attr-defined]
                winreg.HKEY_LOCAL_MACHINE,  # type: ignore[attr-defined]
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
            )
            winreg.CloseKey(key)  # type: ignore[attr-defined]
            return True
        except OSError as e:
            self._set_reason(f"Uninstall registry key unreadable: {e}")
            return False

    def _can_list_services(self):
        """Probe whether the Service Control Manager opens for enumeration.

        Delegates to windows_services.probe_access, which makes the collector's
        own pywin32 import and SCM open, so the probe and the collector cannot
        disagree on what "available" means.
        """
        available, reason = probe_services_access()
        if not available:
            self._set_reason(reason)
        return available

    def _can_read_windows_update(self):
        """Probe whether the Windows Update reader's reads answer.

        Delegates to windows_update.probe_access, which makes the reader's own
        registry open and COM read, so the probe and the reader cannot
        disagree on what "available" means. The COM read only while the
        config enables the reader (N4: it may demand-start wuauserv); the
        next probe after the key appears (at most the full re-probe's
        5 minutes) reads it.
        """
        available, reason = probe_windows_update_access(
            com="windows_update" in self._enabled_capabilities
        )
        if not available:
            self._set_reason(reason)
        return available

    def get(self, capability, default=False):
        """Get a specific capability status."""
        return self.capabilities.get(capability, default)

    def get_all(self):
        """Get all capability statuses."""
        return self.capabilities.copy()

    def get_reasons(self):
        """Return {capability: reason} for capabilities currently unavailable.

        Reason is a short string captured by the probe method (e.g.,
        "nvmlInit failed: NVML Shared Library Not Found"). Sent to the
        backend in static_data so dashboards can show per-host failure
        reasons without an SSH session.
        """
        return self._capability_reasons.copy()

    def get_unavailable(self):
        """Get list of unavailable capabilities."""
        return [cap for cap, available in self.capabilities.items() if not available]

    def get_available(self):
        """Get list of available capabilities."""
        return [cap for cap, available in self.capabilities.items() if available]


# Global instance - initialized lazily
_probe = None


def get_permissions():
    """Get or create the global PermissionProbe instance."""
    global _probe
    if _probe is None:
        _probe = PermissionProbe()
    return _probe


def print_capabilities_banner():
    """Print a banner showing available and unavailable capabilities.

    Every line goes through debug.write_line, which never raises (#285): the
    banner runs in Agent.__init__, and a bare print() to a stdout that cannot
    be written (OpenRC's output_log on a full disk, a nohup redirect to a
    full file) raised OSError there, so the agent could not start and its
    supervisor restarted it in a loop.
    """
    probe = get_permissions()
    caps = probe.get_all()

    groups = WINDOWS_BANNER_GROUPS if is_windows() else LINUX_BANNER_GROUPS
    core_metrics = groups[0][1]  # first group is always Core Metrics

    write_line("")
    write_line("=" * 60)
    write_line("  Fivenines Agent - Capabilities Detection")
    write_line("=" * 60)
    write_line("")

    def print_section(title, caps_list):
        write_line(f"  {title}:")
        for cap in caps_list:
            status = caps.get(cap, False)
            icon = "[+]" if status else "[-]"
            name = cap.replace("_", " ").title()

            # cgroup is tri-state: "v1", "v2", or None. Show the version
            # next to the name when available so operators can see at a
            # glance which hierarchy is in use.
            if cap == "cgroup" and status:
                name = f"Cgroup {status}"

            hint = None if status else _capability_hint(cap)
            hint = f" ({hint})" if hint else ""

            write_line(f"    {icon} {name}{hint}")
        write_line("")

    for title, caps_list in groups:
        print_section(title, caps_list)

    unavailable = probe.get_unavailable()
    if unavailable:
        # Filter out core metrics that shouldn't fail
        important_unavailable = [c for c in unavailable if c not in core_metrics]
        if important_unavailable:
            write_line(
                "  [!] Some features unavailable. See: https://docs.fivenines.io/agent/permissions"
            )
    else:
        write_line("  [+] Full monitoring capabilities available")

    write_line("")
    write_line("=" * 60)
    write_line("")
