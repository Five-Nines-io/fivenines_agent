#!/usr/bin/python

import json
import math
import os
import signal
import sys
import time
import traceback

import psutil

try:
    import systemd_watchdog
except ImportError:
    systemd_watchdog = None

from fivenines_agent import journal_policy, shutdown
from fivenines_agent.agent_update import (
    HealthRecords,
    UpdateRequest,
    UserUpdater,
    updater_status,
    user_install_dir,
)
from fivenines_agent.cli import VERSION
from fivenines_agent.collectors import (
    COLLECTORS,
    _capability_key_for,
    _collect_with_telemetry,
    collect_metrics,
)
from fivenines_agent.debug import debug_enabled, log
from fivenines_agent.docker_image_inventory import (
    ImageInventoryCoordinator,
    ImageInventoryUploader,
    apply_rescan_requests,
    build_image_inventory,
    select_and_enqueue,
)
from fivenines_agent.env import (
    config_dir,
    dry_run,
    env_file,
    get_user_context,
    is_windows,
)
from fivenines_agent.files import file_handles_limit, file_handles_used, handle_count
from fivenines_agent.ip import get_ip
from fivenines_agent.load_average import load_average
from fivenines_agent.log_capture import CaptureCoordinator, evaluate_and_enqueue
from fivenines_agent.log_lines import CURSOR_FILE as LOG_LINES_CURSOR
from fivenines_agent.log_lines import LogLines
from fivenines_agent.log_uploader import LogUploader
from fivenines_agent.logs import build_capture_bundle
from fivenines_agent.machine_id import get_machine_id
from fivenines_agent.machine_identity import get_machine_identity
from fivenines_agent.mqtt import mqtt_metrics, shutdown_mqtt
from fivenines_agent.node_exporters import NodeExporters
from fivenines_agent.os_info import uname_dict
from fivenines_agent.package_state import PackageStateWorker, dry_run_payload
from fivenines_agent.package_state import requested as package_state_requested
from fivenines_agent.packages import packages_sync
from fivenines_agent.pbs import reset_timeout_holds as reset_pbs_timeout_holds
from fivenines_agent.permissions import get_permissions, print_capabilities_banner
from fivenines_agent.ping import tcp_ping
from fivenines_agent.prometheus_lookup import PrometheusLookup, without_addresses
from fivenines_agent.prometheus_questions import PrometheusQuestions, without_answers
from fivenines_agent.remote_shell import make_remote_shell
from fivenines_agent.scrub import log_safe
from fivenines_agent.server_address import load_env_file
from fivenines_agent.signal_flag import SignalFlag
from fivenines_agent.synchronization_queue import SynchronizationQueue
from fivenines_agent.synchronizer import QueuedPayload, Synchronizer, serialize_payload
from fivenines_agent.systemd import (
    force_inventory_resend,
    refresh_runtime_caches,
    systemd_inventory_sync,
)
from fivenines_agent.ubuntu_pro import ubuntu_pro_status
from fivenines_agent.uptime_checks import UptimeChecks
from fivenines_agent.windows_update import WindowsUpdateWorker
from fivenines_agent.windows_update import dry_run_payload as windows_update_dry_run
from fivenines_agent.windows_update import windows_update_requested

# The longest collection interval the agent waits for (a day).
MAX_INTERVAL = 86400
# The longest the agent waits between two feeds of the systemd watchdog
# while it sleeps between ticks (#392): a third of the unit's WatchdogSec=90,
# so an interval of 90s or more is slept in slices, never in one wait that
# systemd ends with SIGABRT.
WATCHDOG_FEED_PERIOD = 30

CONFIG_DIR = config_dir()
load_env_file(env_file())

# Exit event for safe shutdown
exit_event = SignalFlag()
# Event to signal permission refresh needed
refresh_permissions_event = SignalFlag()

# Sentinel for "no permissions_recheck_token observed yet", so the first
# observation (including a real token already set when the agent restarts)
# only baselines and does not fire a spurious reprobe.
_RECHECK_UNSET = object()

# Max ping targets honoured per tick. Each tcp_ping blocks up to 5s and the
# loop runs SEQUENTIALLY on the watchdog-bounded collection loop, so an
# unbounded server-pushed ping map (hostile config, or just a fat-fingered
# region list) of firewalled hosts could stretch a tick past WatchdogSec=90
# and restart-loop the whole fleet. Same bound-the-untrusted-config posture
# as journal_policy.MAX_FILTER_UNITS and the image-inventory MAX_RESCAN_* caps.
MAX_PING_TARGETS = 10

# Max chars for a ping region or host from the untrusted config. Real region
# names and hostnames are well under this; an oversized entry would otherwise
# become a multi-megabyte payload key (data["ping_<region>"]) or a huge
# string fed to the resolver. Same posture as the image-inventory
# MAX_FIELD_CHARS.
MAX_PING_FIELD_CHARS = 200

# Wall-clock budget for the whole ping loop. The count cap alone still allows
# 10 x 5s connect timeouts = 50s, and tcp_ping's timeout does NOT cover
# getaddrinfo (DNS resolution has no timeout), so a resolver outage could
# stretch each target well past 5s. Targets past the deadline are skipped for
# the tick.
PING_LOOP_DEADLINE = 30

# Process-once guard for the ping-cap warning (avoids per-tick log spam).
_ping_capped_warned = False

# Rotating start offset for over-cap ping maps, so the cap/deadline never
# starves the SAME config-order tail on every tick -- each tick begins the
# window MAX_PING_TARGETS further along, giving every target a turn.
_ping_rotation = 0


def _capped_ping_targets(ping_config):
    """Up to MAX_PING_TARGETS well-formed (region, host) pairs, warning once
    when the server-pushed map exceeds the cap. Oversized region/host strings
    are dropped (len() is O(1); no copy of a hostile multi-MB entry is ever
    made). A non-dict value -- the plain-boolean config shape used by other
    keys, or garbage -- yields [] rather than crashing the loop: an
    AttributeError here would escape _collect_metrics and exit the agent into
    a Restart=always crash loop against the same config."""
    global _ping_capped_warned, _ping_rotation
    if not isinstance(ping_config, dict):
        return []
    items = [
        (region, host)
        for region, host in ping_config.items()
        if isinstance(region, str)
        and isinstance(host, str)
        and len(region) <= MAX_PING_FIELD_CHARS
        and len(host) <= MAX_PING_FIELD_CHARS
    ]
    if len(items) <= MAX_PING_TARGETS:
        return items
    if not _ping_capped_warned:
        log(
            f"ping config has {len(items)} targets; honouring "
            f"{MAX_PING_TARGETS}/tick (rotating) to stay under the systemd "
            "watchdog",
            "error",
        )
        _ping_capped_warned = True
    start = _ping_rotation % len(items)
    _ping_rotation += MAX_PING_TARGETS
    rotated = items[start:] + items[:start]
    return rotated[:MAX_PING_TARGETS]


# Permissive config used only in --dry-run so every collector that has the
# capability runs, without contacting the API. The keys mirror what the server
# would normally return for a fully-enabled install. Adding a new collector?
# Add its config_key here so dry-run actually exercises it.
_DRY_RUN_CONFIG = {
    "enabled": True,
    "interval": 60,
    "request_options": {"timeout": 5, "retry": 3, "retry_interval": 5},
    "cpu": True,
    "memory": True,
    "network": True,
    "network_interfaces": True,
    "partitions": True,
    "io": True,
    # Block device topology (#155): host-local sysfs read with no external
    # config, the zfs/fail2ban class; reports null off Linux.
    "io_topology": True,
    "logs": {"units": ["nginx.service", "ssh.service"]},
    "processes": True,
    "ports": True,
    "temperatures": True,
    "fans": True,
    "nvidia_gpu": True,
    # Shows whether this account can ping: loopback, nothing leaves the host.
    "uptime_checks": [
        {
            "id": "dry-run:ping",
            "version": "1",
            "protocol": "icmp",
            "host": "127.0.0.1",
            "interval": 60,
            "timeout": 2,
        }
    ],
    "smart_storage_health": True,
    "raid_storage_health": True,
    "ceph": {"clusters": [{"name": "ceph"}]},
    # Host-level collector (generic zpool, no external config); True uses the
    # default poll interval. Gated on the "zfs" capability like smart/raid.
    "zfs": True,
    "redis": {"port": 6379},
    # The local mongod on its default port, without credentials (#258): enough
    # for --dry-run to prove pymongo loads and connects in a built binary (the
    # sections a mongod with access control refuses read not_authorized). A
    # dict, not {}, which the `if not config_value` gate would skip. Costs the
    # 5s server selection timeout on a host where nothing listens on 27017.
    "mongodb": {"host": "127.0.0.1", "port": 27017},
    "fail2ban": True,
    "disk_health": True,
    # Windows services: no external config, the disk_health class; reports
    # null off Windows.
    "windows_services": True,
    # True (not a dict) -> docker_metrics() runs with default socket resolution.
    # Without this key, --dry-run never exercised the Docker collector at all.
    # Gated on the "docker" capability, so it is a no-op where the socket is
    # unreachable. Image inventory is intentionally NOT enabled here: it uploads
    # off the collection loop and dry-run has no synchronizer, mirroring how
    # capture_logs is absent from this config.
    "docker": True,
    # Dict (not bare True) because systemd_metrics takes **kwargs; scan=False
    # exercises the per-tick health surface without the inventory POST (skipped
    # in dry-run anyway, since there's no synchronizer to dispatch through).
    "systemd": {"scan": False},
    # Host-local VPN collectors with no external config, same class as zfs and
    # fail2ban. Both are safe no-ops where the CLI is absent (they report null),
    # so enabling them here costs nothing and makes --dry-run actually show the
    # WireGuard/Tailscale payload -- the docker lesson two entries up.
    "wireguard": True,
    "tailscale": True,
    # The apt state (agent #347): read once and printed under data["apt_state"]
    # in --dry-run only. Outside dry-run it is POSTed to /apt_state by its own
    # worker thread, never carried in /collect.
    "apt": True,
    # The dnf state (DNF.3): on a Red Hat-like host without apt-get, the same
    # read through the dnf reader, printed under the same key; `dnf_pending`
    # (DNF.5) adds its step 2 sections, `upgrade` and `policy`; `dnf_events`
    # (DNF.7) its step 3, the last transactions' `package_events` (no cursor
    # read or written).
    "dnf": True,
    "dnf_pending": True,
    "dnf_events": True,
    # The yum state (YUM.1): on Amazon Linux 2 and the EL 7 family, the yum
    # reader, printed under the same key.
    "yum": True,
    # The apk state: on Alpine, the apk reader, printed under
    # the same key.
    # (`apk_events` shows the changes the next read would send, writing nothing).
    "apk": True,
    "apk_events": True,
    # The Windows Update state (WIN.1): on Windows, the windows_update reader
    # in place of the apt, dnf and yum readers, printed under the same key.
    "windows_update": True,
    # (WIN.3) and the helper's sections: its snapshot when one is there,
    # `helper.status` absent otherwise (the dry run never runs the helper).
    "windows_update_pending": True,
    # And the last updates Windows installed or failed to (no cursor read or
    # written).
    "windows_update_events": True,
}


# A handler only sets its flag, and a stop's wakes the thread that bounds it. It
# runs in the middle of anything, a print() included, and its own could wait for
# ever on a full pipe.
def _on_exit_signal(signum, frame):
    exit_event.set()
    shutdown.wake_watch()


def _on_sighup(signum, frame):
    refresh_permissions_event.set()


def setup_signals():
    # Not for a dry run: nothing to bound (see Agent._arm_exit_deadline).
    # Before the handlers: a SIGTERM that comes first still ends the process,
    # by its default action.
    if not dry_run():
        shutdown.watch_stop(exit_event)
    signal.signal(signal.SIGTERM, _on_exit_signal)
    signal.signal(signal.SIGINT, _on_exit_signal)
    # SIGHUP is Linux-only; on Windows the agent relies on the periodic
    # auto-reprobe in PermissionProbe.refresh_due (D9).
    if hasattr(signal, "SIGHUP"):
        signal.signal(signal.SIGHUP, _on_sighup)


class Agent:
    # Baselined in __init__ from the first probe; class default keeps
    # partially-constructed instances (tests) from raising in
    # _resync_systemd_runtime before __init__ has run.
    _last_systemd_cap_state = None
    # Set in __init__; the class default keeps partially-constructed instances
    # (tests) working through _cleanup and _handle_apt_state.
    apt_state_worker = None
    update_request = None
    user_install = None
    user_updater = None
    # The systemd watchdog run() feeds, or None (no systemd_watchdog, or not
    # under systemd). Class default for partially-constructed instances.
    _watchdog = None
    health_records = None
    # The lines of the journal (log_lines.LogLines), None off Linux and under
    # --dry-run.
    log_lines = None

    # The remote shell (remote_shell.RemoteShell), None off Linux and under
    # --dry-run.
    remote_shell = None
    # The ping and TCP checks the server assigns (#494).
    uptime_checks = None
    # The neighbours' node_exporters it reads.
    node_exporters = None
    # The Prometheus it is asked to look in.
    prometheus_lookup = None
    # The questions it asks of a customer's Prometheus.
    prometheus_questions = None

    def __init__(self):
        setup_signals()

        log(f"fivenines agent v{VERSION}", "info")

        # Probe permissions and show capabilities banner
        self.permissions = get_permissions()
        print_capabilities_banner()

        # Load token
        self._load_file("TOKEN")

        # Last permissions_recheck_token acted on (see _recheck_token_changed).
        self._last_recheck_token = _RECHECK_UNSET

        # Static info sent with every request
        self.static_data = {
            "version": VERSION,
            "uname": uname_dict(),
            "boot_time": psutil.boot_time(),
            "capabilities": self.permissions.get_all(),
            "capability_reasons": self.permissions.get_reasons(),
            "pending_capabilities": [],
            "user_context": get_user_context(CONFIG_DIR),
            "machine_id": get_machine_id(),
        }
        # Read once, here: absent (never null) when this machine has neither
        # digest.
        machine_identity = get_machine_identity()
        if machine_identity is not None:
            self.static_data["machine_identity"] = machine_identity

        # Auto-update (step 1 of the design): the request relayed to the
        # updater and the health records it judges a new version by. Neither
        # writes anything under --dry-run (no synchronizer, no config).
        self.update_request = UpdateRequest(
            VERSION, CONFIG_DIR, stopping=exit_event.is_set
        )
        self.health_records = None if dry_run() else HealthRecords(VERSION, CONFIG_DIR)
        # A user installation's updater is started by the agent itself (no
        # timer, no root): never under --dry-run, which still reports its
        # status.
        self.user_install = user_install_dir()
        self.user_updater = None
        if self.user_install is not None and not dry_run():
            self.user_updater = UserUpdater(
                self.user_install,
                self.update_request.path,
                stopping=exit_event.is_set,
            )

        # The ping and TCP checks the server assigns: their threads start with
        # the first one. The synchronizer tells its link how each send to
        # /collect fared, which decides the results that may leave.
        self.uptime_checks = UptimeChecks()
        # The node_exporters it reads, on threads of their own too.
        self.node_exporters = NodeExporters()
        self.prometheus_lookup = PrometheusLookup()
        self.prometheus_questions = PrometheusQuestions()

        self.queue = SynchronizationQueue(maxsize=100)
        if dry_run():
            # Skip the synchronizer entirely. The synchronizer is a
            # Thread that fetches config from the API at startup and would
            # otherwise block --dry-run on retries (especially with an invalid
            # token), preventing the main loop from ever reaching the
            # exit_event.set() at the end of the first collection tick. We use
            # _DRY_RUN_CONFIG so every collector that has the capability runs.
            self.synchronizer = None
        else:
            self.synchronizer = Synchronizer(
                self.token,
                self.queue,
                self.static_data,
                health=self.health_records,
                link=self.uptime_checks.link,
                stopping=exit_event.is_set,
                before_install=self.update_request.withdraw,
            )
            # Told of each config as its answer is read, not at the next tick:
            # somebody may be waiting for a shell. Not among the workers
            # _cleanup stops: its one thread is a daemon that writes no file.
            self.remote_shell = make_remote_shell(
                self.static_data["user_context"], exit_event.is_set
            )
            listeners = []
            if self.remote_shell is not None:
                listeners.append(self.remote_shell.configure)
            # The lines of the services that the server asks for, on a thread
            # and a connection of their own, idle until the config carries the
            # top-level `log_lines` key. Told in the same way: a switch-off
            # that the next answer does not repeat counts.
            if not is_windows():
                synchronizer = self.synchronizer
                self.log_lines = LogLines(
                    synchronizer.lines_conn,
                    lambda: synchronizer.token,
                    os.path.join(CONFIG_DIR, LOG_LINES_CURSOR),
                    exit_event.is_set,
                )
                listeners.append(self.log_lines.configure)
                self.log_lines.start()
            self.synchronizer.on_config = tuple(listeners)
            self.synchronizer.start()

        # Dedicated channel for incident log-capture bundles (Brique A), kept off
        # the metric path so a slow/large /logs upload never blocks collection or
        # /collect. The coordinator applies the capture_id nonce + disk persistence
        # so a backend command fires exactly once and never replays after a restart.
        self.log_queue = SynchronizationQueue(maxsize=20)
        self.capture_coordinator = CaptureCoordinator(
            os.path.join(CONFIG_DIR, "last_capture_id")
        )
        if self.synchronizer is None:
            self.log_uploader = None
        else:
            self.log_uploader = LogUploader(
                self.log_queue,
                build_capture_bundle,
                self.synchronizer.send_logs,
                on_success=self.capture_coordinator.mark_uploaded,
                on_failure=self.capture_coordinator.mark_failed,
            )
            self.log_uploader.start()

        # Dedicated channel for Docker image OS-package inventory (image vuln
        # scanning phase 1), kept off the metric path like the log-capture channel
        # above: N archive fetches + tar parsing + a POST must never stretch a
        # tick. The coordinator tracks done digests on disk so each immutable
        # image is extracted exactly once, forever.
        self.image_inventory_queue = SynchronizationQueue(maxsize=20)
        self.image_inventory_coordinator = ImageInventoryCoordinator(
            os.path.join(CONFIG_DIR, "image_inventory_done")
        )
        if self.synchronizer is None:
            self.image_inventory_uploader = None
        else:
            self.image_inventory_uploader = ImageInventoryUploader(
                self.image_inventory_queue,
                build_image_inventory,
                self.synchronizer.send_image_packages,
                on_success=self.image_inventory_coordinator.mark_done,
                on_failure=self.image_inventory_coordinator.mark_failed,
            )
            self.image_inventory_uploader.start()

        # The package state (agent #347, DNF.3, YUM.1): its own worker thread
        # and endpoint, idle until the server's config carries the top-level
        # `apt`, `dnf` or `yum` key. Hourly, off the collection loop
        # (WatchdogSec=90). On Windows the same slot
        # holds the Windows Update reader (WIN.1), idle until the top-level
        # `windows_update` key: one package-state worker per host.
        if self.synchronizer is None:
            self.apt_state_worker = None
        else:
            worker_class = WindowsUpdateWorker if is_windows() else PackageStateWorker
            self.apt_state_worker = worker_class(self.synchronizer.send_apt_state)
            self.apt_state_worker.start()

        # Set to True after SIGHUP so the next systemd_inventory_sync resends
        # the full snapshot regardless of hash equality.
        self._systemd_force_resend = False

        # Last (systemd, cgroup) capability values the collector cache was
        # synced to. Baselined from the initial probe so tick 1 does not trigger
        # a spurious re-detect; _resync_systemd_runtime fires only on a change.
        _init_caps = self.permissions.get_all()
        self._last_systemd_cap_state = (
            _init_caps.get("systemd"),
            _init_caps.get("cgroup"),
        )

    def _load_file(self, filename):
        try:
            path = os.path.join(CONFIG_DIR, filename)
            with open(path, "r") as f:
                setattr(self, filename.lower(), f.read().strip())
        except FileNotFoundError:
            log(f"{filename} file is missing", "error")
            sys.exit(2)

    def run(self):
        # Notify systemd watchdog (no-op on non-systemd systems like Alpine)
        if systemd_watchdog is not None:
            wd = systemd_watchdog.watchdog()
            wd.ready()
        else:
            wd = None
        # _wait_interval feeds it while it sleeps (#392).
        self._watchdog = wd

        # Non-zero unless the loop ends because exit_event was set (SIGTERM,
        # SIGINT, or dry-run's single tick). An unexpected exception must not
        # exit 0 (#272): when the agent exits 0, WinSW reports the service
        # STOPPED and the SCM's failure actions never run, so a Windows host
        # stayed silent until someone started the service. systemd's
        # Restart=always and OpenRC's supervise-daemon restart either way.
        exit_code = 1
        try:
            while not exit_event.is_set():
                if wd is not None:
                    wd.notify()
                self._handle_sighup_refresh()

                # Refresh config if disabled. In --dry-run we use a static
                # permissive config so we never contact the API.
                if self.synchronizer is None:
                    self.config = _DRY_RUN_CONFIG
                    self._apply_config_driven_refresh(self.config)
                else:
                    self.config = self.synchronizer.get_config()
                    if exit_event.is_set():
                        break
                    # The fetch can take a whole retry ladder (up to
                    # SEND_LADDER_BUDGET, and its last attempt past it):
                    # the collection after it gets a window of its own.
                    if wd is not None:
                        wd.notify()
                    # Whether monitoring is enabled or not: the request
                    # follows the server's config (absent key, no request).
                    # First, on the config just read: the refresh below can
                    # take seconds.
                    if self.update_request is not None:
                        # Not self.config: another may be installed since.
                        requested = self.synchronizer.with_config(
                            self.update_request.apply
                        )
                        if self.user_updater is not None:
                            self.user_updater.poll(
                                requested,
                                asked=self.update_request.asked,
                                leftover=self.update_request.leftover,
                            )
                    # Run config-driven permission refresh in BOTH the enabled
                    # and the disabled branch so the on-demand recheck token and
                    # fast gap detection work for not-yet-enabled onboarding
                    # hosts too.
                    self._apply_config_driven_refresh(self.config)
                    if not self.config.get("enabled", False):
                        # The apt state worker schedules itself: tell it the
                        # host is off, or it keeps reading and posting.
                        if self.apt_state_worker is not None:
                            self.apt_state_worker.update({}, False)
                        if self.log_lines is not None:
                            self.log_lines.update(False, paused=True)
                        if self.uptime_checks is not None:
                            self.uptime_checks.forget()
                        if self.node_exporters is not None:
                            self.node_exporters.forget()
                        if self.prometheus_lookup is not None:
                            self.prometheus_lookup.forget()
                        if self.prometheus_questions is not None:
                            self.prometheus_questions.forget()
                        self._forget_snmp_targets()
                        # Its broker connections stay open between two
                        # rounds, and there is no next round to close them.
                        shutdown_mqtt()
                        # Poll through the queue only once a config fetch has
                        # succeeded (enabled is False, not still None). Before
                        # that, self.token may still be an enrollment token,
                        # and a queued request drains on the synchronizer
                        # thread OUTSIDE the single-flight fetch guard: during
                        # an API outage at install time it could race the
                        # direct fetch above and enroll the host twice. While
                        # enabled is None, get_config() above already retries
                        # every pass, so the queued poll adds nothing.
                        # Nor once a stop is asked: the exit would wait for
                        # the answer.
                        if (
                            self.config.get("enabled") is not None
                            and not exit_event.is_set()
                        ):
                            self.queue.put({"get_config": True, **self.static_data})
                            # The server switched this host off: its loop
                            # runs, with nothing to collect (an update the
                            # updater judges is kept, unconfirmed).
                            if self.health_records is not None:
                                self.health_records.tick_idle(
                                    self._collection_interval(self.config)
                                )
                        exit_event.wait(25)
                        continue

                # A stop asked during the refresh: no round begins. Before the
                # capture, whose own look comes after a lock, which its uploader
                # can hold while it writes to a slow disk.
                if exit_event.is_set():
                    break
                self._handle_capture_request(self.config)
                if self.log_lines is not None:
                    self.log_lines.update(self.permissions.get("journald"))

                data = self.static_data.copy()
                data["ts"] = time.time()
                start = time.monotonic()
                self._telemetry = {}

                # Asked right before the round's first reading: the files read
                # and written above can take time on a slow disk. What begins
                # there (an update, a capture) asks right before it does.
                if exit_event.is_set():
                    break
                # Handed to their own threads before the collectors run, and
                # read once everything else is done.
                self._begin_uptime_checks(data, start)
                self._begin_node_exporters(data, start)
                self._begin_prometheus_lookup(start)
                self._begin_prometheus_questions(data, start)
                self._collect_metrics(data, start)
                # The four that send apart from the round's payload begin
                # nothing once a stop is asked: no send of theirs would start.
                self._handle_image_inventory(data)
                self._handle_apt_state(data)

                if wd is not None:
                    # A feed before each synchronous POST: the packages and
                    # inventory sends each retry with backoff during an API
                    # outage (up to SEND_LADDER_BUDGET apiece), and a tick
                    # stretched past WatchdogSec=90 would get the agent
                    # SIGABRT-killed into a restart loop exactly when
                    # buffering matters most.
                    wd.notify()
                self._packages_sync_with_telemetry()
                if wd is not None:
                    wd.notify()
                self._systemd_inventory_sync_with_telemetry()
                # One wait for the three that wait: they share its deadline.
                self._finish_uptime_checks(data, start)
                self._finish_node_exporters(data, start)
                self._finish_prometheus_lookup(data)
                self._finish_prometheus_questions(data, start)
                data["_telemetry"] = self._telemetry

                # Running time and enqueue
                running_time = time.monotonic() - start
                data["running_time"] = running_time

                # Gate on debug_enabled: log() checks the level only after its
                # argument is built, so an unguarded call would pretty-print
                # the ENTIRE payload (json.dumps, indent=2) on every tick at
                # any log level -- real CPU on hosts with many processes/
                # containers/units, discarded immediately.
                if debug_enabled():
                    self._show_payload(data)
                # Exit immediately in dry-run
                if dry_run():
                    exit_event.set()
                else:
                    # Compress at enqueue time so the buffering queue holds a
                    # small gzip blob per tick instead of the full payload
                    # object graph: a 100-deep backlog of raw dicts during an
                    # API outage is hundreds of MB of RSS on a busy host.
                    # Serialization now runs on THIS loop (it used to live on
                    # the synchronizer thread), so a non-JSON-serializable
                    # value from one collector must drop the tick, not crash
                    # the whole agent into a Restart=always loop.
                    try:
                        blob = serialize_payload(data)
                    except (TypeError, ValueError) as e:
                        log(
                            f"Payload serialization failed; dropping tick: {e}", "error"
                        )
                        blob = None
                    if blob is not None:
                        # Queued with the tick's start, taken before any
                        # collector ran: every age in the payload was taken
                        # after it, so the wait the synchronizer reports from
                        # it (#246) makes an age read older than it is,
                        # not fresher (QUEUED_MS_HEADER names what it
                        # cannot measure).
                        settled = self._carried_by(data)
                        self.queue.put(QueuedPayload(blob, start, settled))
                        # Only a tick whose payload was queued counts: a
                        # release whose payload never serializes is not
                        # healthy, however many collections it runs.
                        if self.health_records is not None:
                            self.health_records.tick_completed(
                                self._collection_interval(self.config)
                            )
                    self._wait_interval(start)
            if self.synchronizer is not None:
                self._finish_before_a_stop()
            exit_code = 0

        except BaseException as e:
            # Log unexpected errors before exiting, with the traceback: the
            # service manager restarts the agent, so a crash can repeat, and
            # this is all that is left to find where. BaseException too: a
            # KeyboardInterrupt or a BaseException a collector leaked would
            # otherwise be replaced by _cleanup's SystemExit without a line.
            # log_safe: the message can quote a config value or an API body
            # (redacted), and a newline in it cannot forge journal lines. The
            # traceback is the stack frames only (file, line, function and
            # source line, never a runtime value): format_exc() would repeat
            # the message split at its newlines, and a secret split across
            # two lines escapes the redaction.
            # Before the first line: a stdout nobody reads would otherwise hold
            # the process here (#284).
            self._begin_shutdown(exit_code)
            log(f"Error: {type(e).__name__}: {log_safe(e)}", "error")
            log("Traceback (most recent call last):", "error")
            for frame in traceback.format_tb(e.__traceback__):
                for line in frame.splitlines():
                    log(log_safe(line), "error")
        finally:
            self._cleanup(exit_code)

    def _finish_before_a_stop(self):
        """What a stop leaves for no later agent, once no round is left, whichever
        way the loop ended: the answer on its way that can enroll this host, or
        that can withdraw an update request from before this agent. Every later
        answer sees to that by itself (UpdateRequest)."""
        if self._watchdog is not None:
            self._watchdog.notify()
        request = self.update_request
        held = request is not None and self.synchronizer.with_config(
            lambda _config: request.held() is not None
        )
        self.synchronizer.finish_enrollment(for_config=held)

    def _begin_uptime_checks(self, data, tick_started):
        """Start the ping and TCP checks that are due (#494). They run on
        threads of their own while the collectors do; the tick's results are
        read by _finish_uptime_checks.

        data["uptime_checks"] exists only while the config carries the list:
        null here, and still null in the payload if either half fails.
        """
        if self.uptime_checks is None:
            return
        entries = self.config.get("uptime_checks")
        if not isinstance(entries, list):
            self.uptime_checks.forget()
            return
        # Any answer but False lets a check try: an agent that cannot tell
        # must not say "this agent cannot ping".
        can_ping = self.permissions.get("icmp_ping", None) is not False
        data["uptime_checks"] = None
        began = self._collect(
            "uptime_checks_begin",
            self._run_uptime_checks,
            entries,
            tick_started,
            can_ping,
        )
        if began:
            data["uptime_checks"] = []

    def _run_uptime_checks(self, entries, tick_started, can_ping):
        self.uptime_checks.begin(entries, tick_started, can_ping)
        return True

    def _finish_uptime_checks(self, data, tick_started):
        """The results of the checks that ended since the last payload. Waits
        for the ones still running until 10s after the tick's start at most
        (half the interval if shorter), or until the agent is stopped."""
        if data.get("uptime_checks") is None:
            return
        data["uptime_checks"] = self._collect(
            "uptime_checks",
            self.uptime_checks.results,
            tick_started,
            self._collection_interval(self.config),
            exit_event.is_set,
        )

    def _begin_node_exporters(self, data, tick_started):
        """Start the reads of our neighbours' node_exporters that are due, on
        threads of their own. data["node_exporters"] exists only while the
        config names a target: null here, and still null in the payload if
        either half fails."""
        if self.node_exporters is None:
            return
        entries = self.config.get("node_exporter_targets")
        if not isinstance(entries, list) or not entries:
            self.node_exporters.forget()
            return
        data["node_exporters"] = None
        began = self._collect(
            "node_exporters_begin",
            self._run_node_exporters,
            entries,
            tick_started,
        )
        if began:
            data["node_exporters"] = []

    def _run_node_exporters(self, entries, tick_started):
        self.node_exporters.begin(
            entries,
            self.config.get("node_exporter_families"),
            tick_started,
            self._collection_interval(self.config),
        )
        return True

    def _finish_node_exporters(self, data, tick_started):
        """The reads that ended since the last payload. The wait is
        _finish_uptime_checks' own, for the targets that answer alone."""
        if data.get("node_exporters") is None:
            return
        data["node_exporters"] = self._collect(
            "node_exporters",
            self.node_exporters.results,
            tick_started,
            self._collection_interval(self.config),
            exit_event.is_set,
            self.queue.weight(),
        )

    def _begin_prometheus_lookup(self, tick_started):
        """Start the lookup the config asks for, on threads of its own."""
        if self.prometheus_lookup is None:
            return
        entry = self.config.get("prometheus_lookup")
        if entry is None:
            self.prometheus_lookup.forget()
            return
        self._collect(
            "prometheus_lookup_begin",
            self.prometheus_lookup.begin,
            entry,
            tick_started,
        )

    def _finish_prometheus_lookup(self, data):
        """data["prometheus_lookup"] exists in the first payload after the
        lookup ended, and in a later one only when that one was not taken. Never
        waited for."""
        if (
            self.prometheus_lookup is None
            or self.config.get("prometheus_lookup") is None
        ):
            return
        answer = self._collect("prometheus_lookup", self.prometheus_lookup.answer)
        if answer is not None:
            data["prometheus_lookup"] = answer

    def _begin_prometheus_questions(self, data, tick_started):
        """Start the rounds of questions that are due, on threads of their own.
        data["prometheus_answers"] exists only while the config names a
        Prometheus to ask: null here, and still null in the payload if either
        half fails."""
        if self.prometheus_questions is None:
            return
        entries = self.config.get("prometheus_questions")
        if not isinstance(entries, list) or not entries:
            self.prometheus_questions.forget()
            return
        data["prometheus_answers"] = None
        began = self._collect(
            "prometheus_questions_begin",
            self._run_prometheus_questions,
            entries,
            tick_started,
        )
        if began:
            data["prometheus_answers"] = []

    def _run_prometheus_questions(self, entries, tick_started):
        self.prometheus_questions.begin(entries, tick_started)
        return True

    def _finish_prometheus_questions(self, data, tick_started):
        """The rounds that ended since the last payload. The wait is
        _finish_node_exporters' own, for the ones that answer fast alone."""
        if data.get("prometheus_answers") is None:
            return
        data["prometheus_answers"] = self._collect(
            "prometheus_questions",
            self.prometheus_questions.results,
            tick_started,
            self._collection_interval(self.config),
            exit_event.is_set,
            self.queue.weight(),
        )

    def _carried_by(self, data):
        """What to call once the payload of `data` was sent or given up, with
        whether the server took it. None when nobody asks."""
        carried = []
        if data.get("uptime_checks"):
            carried.append(self.uptime_checks.link.carry())
        if data.get("prometheus_lookup"):
            carried.append(self.prometheus_lookup.carry())
        if data.get("prometheus_answers"):
            carried.append(self.prometheus_questions.carry())

        def settled(taken):
            for one in carried:
                one(taken)

        return settled if carried else None

    def _forget_snmp_targets(self):
        """No device to poll (every one removed, or the host switched off): the
        state of the polls goes, or an answer still on its way would read as
        fresh when the device comes back. Housekeeping, no telemetry."""
        try:
            from fivenines_agent.snmp import forget_targets

            forget_targets()
        except Exception as e:
            log(f"SNMP state reset failed: {e}", "error")

    def _collect_metrics(self, data, tick_started=None):
        # Core metrics (always enabled). load_average is Linux-only - psutil's
        # Windows emulation drops to zero on idle systems and resets on
        # process restart, so we omit the key entirely on Windows rather
        # than ship a value that's more misleading than informative.
        if not is_windows():
            data["load_average"] = self._collect("load_average", load_average)
            # Ubuntu Pro entitlement (server #746). Unconditional: no config
            # key, no capability gate, no version gate -- the server preserves
            # its stored columns on the null every non-Ubuntu host reports, so
            # there is nothing to switch on. Internally cached, so this costs a
            # dict lookup on all but one tick in fifteen minutes.
            data["ubuntu_pro"] = self._collect("ubuntu_pro", ubuntu_pro_status)
        self._collect_file_handles(data)
        # The updater's status (null when none is installed): read every
        # tick, it is one small root-written file.
        data["agent_update"] = self._collect(
            "agent_update",
            updater_status,
            directory=CONFIG_DIR,
            install=self.user_install,
        )
        if self.remote_shell is not None:
            data["remote_shell"] = self._collect(
                "remote_shell", self.remote_shell.report
            )
        if self.log_lines is not None and self.log_lines.is_on():
            data["log_lines"] = self._collect("log_lines", self.log_lines.report)

        # Conditional metrics via registry, gated by capability where available
        collect_metrics(self.config, data, self._telemetry, self.permissions.get_all())

        # Special-case collectors (unique dispatch patterns)
        if self.config.get("ping"):
            ping_deadline = time.monotonic() + PING_LOOP_DEADLINE
            for region, host in _capped_ping_targets(self.config["ping"]):
                if time.monotonic() > ping_deadline:
                    log(
                        f"ping loop exceeded {PING_LOOP_DEADLINE}s; skipping "
                        "remaining targets this tick",
                        "error",
                    )
                    break
                data[f"ping_{region}"] = self._collect(f"ping_{region}", tcp_ping, host)
        if self.config.get("ipv4"):
            data["ipv4"] = self._collect("ipv4", get_ip, ipv6=False)
        if self.config.get("ipv6"):
            data["ipv6"] = self._collect("ipv6", get_ip, ipv6=True)
        snmp_targets = self.config.get("snmp_targets", [])
        if snmp_targets:
            from fivenines_agent.snmp import snmp_metrics

            data["snmp_metrics"] = self._collect(
                "snmp_metrics",
                snmp_metrics,
                snmp_targets,
                tick_started=tick_started,
            )
        else:
            self._forget_snmp_targets()
        # MQTT: persistent background subscriptions. Reconcile runs on every
        # collection tick (this enabled path) even when the key is absent, so
        # removing the config tears the clients down; the snapshot is None until
        # a broker is configured, so data["mqtt"] stays absent for unconfigured
        # hosts (old servers see no new key). A live-but-failing broker returns
        # an error envelope (not None), so a real failure is never confused with
        # "unconfigured". (A host switched off skips collection: the loop's
        # disabled branch closes its clients.)
        mqtt_snapshot = self._collect("mqtt", mqtt_metrics, self.config.get("mqtt"))
        if mqtt_snapshot is not None:
            data["mqtt"] = mqtt_snapshot

    def _collect_file_handles(self, data):
        """Emit file-handle metrics under OS-appropriate keys (D2/D10).

        Linux reports used/limit pairs derived from /proc/sys/fs/file-nr.
        Windows has no equivalent; instead it reports the total kernel handle
        count under its own key so the backend does not conflate the two
        semantically distinct metrics.
        """
        if is_windows():
            data["handle_count"] = self._collect("handle_count", handle_count)
        else:
            data["file_handles_used"] = self._collect(
                "file_handles_used", file_handles_used
            )
            data["file_handles_limit"] = self._collect(
                "file_handles_limit", file_handles_limit
            )

    def _collect(self, name, fn, *args, **kwargs):
        return _collect_with_telemetry(name, fn, self._telemetry, *args, **kwargs)

    def _packages_sync_with_telemetry(self):
        # packages_sync POSTs to /packages, which we skip in --dry-run since
        # there's no synchronizer to dispatch through.
        if self.synchronizer is None or exit_event.is_set():
            return
        self._collect(
            "packages_sync", packages_sync, self.config, self.synchronizer.send_packages
        )

    def _handle_capture_request(self, config):
        """Enqueue an incident log-capture job when the backend issues a new
        capture_logs command. The coordinator owns the nonce + allowlist + expiry;
        the LogUploader thread runs the actual journalctl capture off the loop.
        No-op when log uploading is disabled (dry-run / no synchronizer)."""
        if self.log_uploader is None:
            return
        evaluate_and_enqueue(
            self.capture_coordinator,
            self.log_queue,
            config,
            stopping=exit_event.is_set,
        )

    def _image_container_map(self, data):
        """{image_id: container_id} for the distinct image digests seen running
        this tick, derived from the already-collected data["docker"] payload (no
        second daemon call). A digest maps to the first container that runs it --
        any container of that image can serve as the archive reader, since we
        read the image's layers, not the container's writable state. Empty when
        Docker metrics were absent or collection failed (data["docker"] is None /
        not a dict), which correctly skips inventory for that tick."""
        docker_data = data.get("docker")
        if not isinstance(docker_data, dict):
            return {}
        result = {}
        for container_id, entry in docker_data.get("containers", {}).items():
            image_id = entry.get("image_id")
            if image_id and image_id not in result:
                result[image_id] = container_id
        return result

    def _handle_image_inventory(self, data):
        """Enqueue OS-package extraction jobs for image digests newly seen on the
        host. This selects at most 3 not-yet-done digests and enqueues them; the
        heavy work (archive fetch + tar parse + POST) runs on the dedicated
        ImageInventoryUploader thread, so a 3-image tick does not extend the tick.
        No-op when the feature is disabled (top-level config key -- never nested
        under config["docker"]) or uploading is off (dry-run / no synchronizer)."""
        if self.image_inventory_uploader is None or exit_event.is_set():
            return
        if not self.config.get("image_inventory"):
            return
        # Server-driven re-inventory (server #676) BEFORE selection, so a digest
        # the server re-opened is offered on THIS tick rather than the next one.
        # Runs even when no digest is running locally: reset() only touches what
        # it knows, and an unknown digest is a no-op.
        apply_rescan_requests(self.image_inventory_coordinator, self.config)
        image_map = self._image_container_map(data)
        if not image_map:
            return
        docker_cfg = self.config.get("docker")
        socket_url = (
            docker_cfg.get("socket_url") if isinstance(docker_cfg, dict) else None
        )
        select_and_enqueue(
            self.image_inventory_coordinator,
            self.image_inventory_queue,
            image_map,
            socket_url,
        )

    def _handle_apt_state(self, data):
        """Hand the tick's config to the apt state worker, which reads and
        posts on its own schedule; in --dry-run (no worker), read once and
        print the payload with the tick's data."""
        if exit_event.is_set():
            return
        journal_readable = self.permissions.get("journald")
        if self.apt_state_worker is not None:
            self.apt_state_worker.update(self.config, journal_readable)
        elif is_windows():
            if windows_update_requested(self.config):
                data["apt_state"] = self._collect(
                    "apt_state", windows_update_dry_run, self.config
                )
        elif package_state_requested(self.config):
            data["apt_state"] = self._collect(
                "apt_state", dry_run_payload, journal_readable, self.config
            )

    def _systemd_inventory_sync_with_telemetry(self):
        # POSTs to /systemd_inventory; skip in --dry-run (no synchronizer to
        # dispatch through), mirroring _packages_sync_with_telemetry.
        if self.synchronizer is None or exit_event.is_set():
            return
        # Skip when the host is not systemd-managed. Mirrors the capability
        # gate the metrics registry already applies via _is_capability_gated.
        # Without this, containers where systemctl exists but the host wasn't
        # booted by systemd would pay subprocess cost on every tick only to
        # fail at list-units.
        if not self.permissions.get("systemd"):
            return
        # Pass the SIGHUP-triggered force flag, but only clear it once the send
        # is confirmed. If the forced send fails (or raises -> _collect returns
        # None), keep the flag so the next tick retries; otherwise an
        # unchanged-units inventory would dedupe-skip and the forced metadata
        # refresh (e.g. a cgroup flip) would be silently lost.
        force = self._systemd_force_resend
        sent = self._collect(
            "systemd_inventory_sync",
            systemd_inventory_sync,
            self.config,
            self.synchronizer.send_systemd_inventory,
            force_resend=force,
        )
        if sent:
            self._systemd_force_resend = False

    def _handle_sighup_refresh(self):
        """SIGHUP-triggered full reprobe. Kept at the top of the loop (needs no
        config) so it stays responsive even when the backend is unreachable."""
        if refresh_permissions_event.is_set():
            refresh_permissions_event.clear()
            log("Received SIGHUP - will refresh capabilities", "info")
            self.permissions.force_refresh()
            # capabilities/reasons/pending are republished by
            # _apply_config_driven_refresh, which always runs later this same
            # tick (both loop branches), so we don't write static_data here.
            print_capabilities_banner()
            # SIGHUP also forces a fresh systemd inventory resend so the next
            # tick re-sends the full snapshot even if its hash is unchanged.
            force_inventory_resend()
            self._systemd_force_resend = True
            # Re-detect the cached systemd version + cgroup hierarchy now. SIGHUP
            # is the operator's "I changed the host" signal -- e.g. an in-place
            # systemd upgrade that crosses the reverse-deps version gate. The
            # capability tuple may NOT flip across such a change, so the
            # flip-gated _resync_systemd_runtime would miss it; refresh here
            # unconditionally. (It keeps the last good version on a transient
            # `systemctl --version` miss, so an unconditional call is safe.)
            refresh_runtime_caches()
            # Same signal, same reason: an operator who just edited
            # journal_units.allow gets it applied now rather than on the next
            # stat. (The policy is stat-cached, so this is belt and braces.)
            journal_policy.reset_cache()
            # And the PBS namespace walks held since one timed out (and the
            # backed-off reads): the storage is repaired, send them again --
            # all but the PBS usage status, kept back for a while so the walks
            # go first (pbs.reset_timeout_holds).
            reset_pbs_timeout_holds()

    def _apply_config_driven_refresh(self, config):
        """Run config-driven permission refresh for this tick, then republish
        capability state for the next payload.

        - On-demand: a changed permissions_recheck_token forces a full reprobe.
        - Otherwise: full probe every REPROBE_INTERVAL plus a cheap selective
          gap re-probe (only enabled-but-missing capabilities) on the throttle
          cadence (default: every tick).
        """
        # Tell the probe which socket the Docker collector will actually use, so
        # _can_access_docker checks a configured/rootless socket_url instead of a
        # hardcoded /var/run/docker.sock. Set before any (re)probe below so the
        # very next probe honors it.
        docker_cfg = config.get("docker")
        self.permissions.set_docker_socket_url(
            docker_cfg.get("socket_url") if isinstance(docker_cfg, dict) else None
        )
        # Also before any (re)probe: a refused sudo probe is retried on time
        # alone only for an enabled feature (PermissionProbe._can_run_sudo),
        # and the windows_update probe makes its COM read only while the
        # reader is on (N4; a top-level key, not a COLLECTORS entry).
        enabled = self._enabled_capability_keys(config)
        if windows_update_requested(config):
            enabled.append("windows_update")
        self.permissions.set_enabled_capabilities(enabled)
        if self._recheck_token_changed(config.get("permissions_recheck_token")):
            self.permissions.force_refresh()
            pending = self._pending_capabilities(config)
        else:
            interval = self._collection_interval(config)
            gap_interval = self._gap_probe_interval(config, interval)
            pending = self._pending_capabilities(config)
            # Recompute only when the gap probe actually flipped a capability;
            # otherwise the pre-probe set is still current, avoiding a second
            # get_all() copy + COLLECTORS scan every tick.
            if self.permissions.refresh_due(pending, gap_interval):
                pending = self._pending_capabilities(config)
        self.static_data["capabilities"] = self.permissions.get_all()
        self.static_data["capability_reasons"] = self.permissions.get_reasons()
        self.static_data["pending_capabilities"] = pending
        # Re-sync the systemd collector's cached cgroup hierarchy / version when
        # the probe just flipped those capabilities (e.g. a cgroup mount that
        # appeared after boot). Runs after the refresh above so it sees the
        # post-probe state from BOTH the SIGHUP force_refresh (earlier this
        # tick) and the config-driven refresh.
        self._resync_systemd_runtime()

    def _resync_systemd_runtime(self):
        """Re-detect the systemd collector's cached host state when the systemd
        or cgroup capability flips.

        The collector caches the cgroup hierarchy and systemd version
        independently of the permission probe, so without this they would stay
        stale (cgroup=None, null per-unit metrics) until a process restart even
        after the gap re-probe marks the capability available. Cheap and rare:
        only fires on an actual capability change, not every tick.
        """
        caps = self.permissions.get_all()
        if "systemd" not in caps and "cgroup" not in caps:
            # Not a systemd-probed host (Windows, or a capability set that
            # never included these keys). Nothing to keep in sync.
            return
        current = (caps.get("systemd"), caps.get("cgroup"))
        if current != self._last_systemd_cap_state:
            self._last_systemd_cap_state = current
            # On a SIGHUP tick that ALSO flips a capability, _handle_sighup_refresh
            # already ran refresh_runtime_caches + force_inventory_resend, so this
            # repeats them. Both are idempotent (re-detect yields the same values;
            # the force flag/None hash are set-twice no-ops) and the trigger is
            # doubly rare, so we don't special-case it.
            refresh_runtime_caches()
            # The inventory hash deliberately excludes cgroup/version metadata,
            # so a flip arriving via the periodic gap re-probe (not SIGHUP) would
            # leave the backend's stored inventory on stale cgroup=null until the
            # next real unit-config change. Force one resend to propagate the new
            # cgroup/version. Baselined in __init__, so this never fires on the
            # first tick -- only on an actual later flip.
            force_inventory_resend()
            self._systemd_force_resend = True

    def _recheck_token_changed(self, token):
        """Nonce state machine for the on-demand "re-detect now" button.

        The first observation only baselines (even a non-null token already set
        when the agent restarts), so a restart never triggers a spurious
        reprobe. A null/absent token resets the baseline. Only a transition to a
        different non-null value fires.
        """
        last = self._last_recheck_token
        if last is _RECHECK_UNSET:
            self._last_recheck_token = token
            return False
        if token is None:
            self._last_recheck_token = None
            return False
        if token != last:
            self._last_recheck_token = token
            return True
        return False

    def _collection_interval(self, config):
        """Collection interval, clamped: a low warmup value (e.g. 5s) is allowed,
        but 0/negative/non-numeric falls back to 60s to avoid a tight loop.
        Python's json reads Infinity and NaN, and an integer of any size:
        none of them is a wait (Event.wait raises past threading.TIMEOUT_MAX),
        so they fall back to 60s too, and a finite value is capped at a day."""
        interval = config.get("interval", 60)
        if isinstance(interval, bool) or not isinstance(interval, (int, float)):
            return 60
        try:
            finite = math.isfinite(interval)
        except OverflowError:
            finite = False
        if not finite or interval <= 0:
            return 60
        return min(interval, MAX_INTERVAL)

    def _gap_probe_interval(self, config, interval):
        """Seconds between selective gap re-probes. Default 0 = every tick;
        permissions_recheck_interval can only THROTTLE (floored at the
        collection interval, since the probe runs once per tick) and is capped
        at 3600."""
        raw = config.get("permissions_recheck_interval")
        if isinstance(raw, bool) or not isinstance(raw, (int, float)) or raw <= 0:
            return 0
        return max(interval, min(raw, 3600))

    def _enabled_capability_keys(self, config):
        """Capability keys of the COLLECTORS the config enables, in registry
        order (smart_storage_health -> smart_storage via the same override
        the gate uses)."""
        return [
            _capability_key_for(config_key)
            for config_key, _collectors in COLLECTORS
            if config.get(config_key)
        ]

    def _pending_capabilities(self, config):
        """Capabilities the operator enabled (config flag truthy) that are
        currently probed False. Drives the selective gap re-probe and is sent in
        the payload for the dashboard "pending + reason" view. Reuses the
        collectors config-key <-> capability-key mapping so the override
        (smart_storage_health -> smart_storage) lives in one place."""
        caps = self.permissions.get_all()
        pending = [
            cap_key
            for cap_key in self._enabled_capability_keys(config)
            if cap_key in caps and not caps[cap_key]
        ]
        # snmp and packages live outside COLLECTORS; use the same
        # present-and-falsy test as the COLLECTORS loop above (an absent cap on
        # this OS is not pending).
        if config.get("snmp_targets") and "snmp" in caps and not caps["snmp"]:
            pending.append("snmp")
        # The ping checks the server assigns, outside COLLECTORS too: re-probed
        # so a host given the right to ping recovers within minutes.
        checks = config.get("uptime_checks")
        if (
            "icmp_ping" in caps
            and not caps["icmp_ping"]
            and isinstance(checks, list)
            and any(isinstance(c, dict) and c.get("protocol") == "icmp" for c in checks)
        ):
            pending.append("icmp_ping")
        # packages.scan (nested dict, mirroring packages_sync's guard) reads a
        # package manager on Linux (the 'packages' cap) and the Uninstall
        # registry on Windows (the 'software_inventory' cap); surface whichever
        # gating cap is present-and-False on this host.
        pkg_cfg = config.get("packages")
        if isinstance(pkg_cfg, dict) and pkg_cfg.get("scan"):
            for pkg_cap in ("packages", "software_inventory"):
                if pkg_cap in caps and not caps[pkg_cap]:
                    pending.append(pkg_cap)
        # cgroup has no collector config key of its own: it gates per-unit
        # metrics inside the systemd collector. Gap-reprobe it alongside systemd
        # so a cgroup mount appearing after boot recovers in ~one interval.
        if config.get("systemd") and "cgroup" in caps and not caps["cgroup"]:
            pending.append("cgroup")
        # The journal for its lines, read by a thread of their own.
        if (
            self.log_lines is not None
            and self.log_lines.is_on()
            and "journald" in caps
            and not caps["journald"]
        ):
            pending.append("journald")
        # windows_update is a top-level key read by its own worker, not a
        # COLLECTORS entry.
        if (
            windows_update_requested(config)
            and "windows_update" in caps
            and not caps["windows_update"]
        ):
            pending.append("windows_update")
        return list(dict.fromkeys(pending))

    @staticmethod
    def _show_payload(data):
        """Log the whole payload. One that cannot be written as JSON costs this
        line alone: whether it leaves is serialize_payload's to say. A dry run
        is there to print it, and fails on it. The addresses that a lookup found
        in a Prometheus are left out, there can be thousands, and so are the answers
        to the questions asked of one: a customer's figures."""
        try:
            found = data.get("prometheus_lookup")
            if found:
                data = {**data, "prometheus_lookup": without_addresses(found)}
            answers = data.get("prometheus_answers")
            if answers:
                data = {**data, "prometheus_answers": without_answers(answers)}
            log(json.dumps(data, indent=2), "debug")
        except Exception as e:
            if dry_run():
                raise
            log(f"Payload not shown: {log_safe(e)}", "debug")

    def _wait_interval(self, start):
        """Sleep until one interval after `start`, the tick's own, or until
        shutdown, with a rest of 0.1s when less than that is left. The packing
        of the payload, which running_time leaves out, is a part of the tick.

        It ends on the comparison the SNMP polls, the checks and the
        node_exporter reads make between two starts, `now - start >= interval`:
        start + interval, as a float, can be the last bit short of it, and each
        of them would lose a whole turn. The next start comes a little later
        still, by what the loop does before it takes it (the config, a
        permission refresh, a capture request).

        In slices of at most WATCHDOG_FEED_PERIOD, feeding the systemd
        watchdog before each (#392): the unit's WatchdogSec=90 killed an agent
        whose interval left more than 90s to sleep, every tick. The feed
        before the first slice also covers the tick's last synchronous send,
        whose attempt can run past the ladder's budget. A feed that takes all
        that was left is followed by no wait.
        """
        interval = self._collection_interval(self.config)
        ended = time.monotonic()
        sleep_time = max(interval - (ended - start), 0.1)
        log(f"Running time: {ended - start:.3f}s", "debug")
        log(f"Sleeping time: {sleep_time * 1000:.0f} ms", "debug")

        def left():
            now = time.monotonic()
            return max(interval - (now - start), 0.1 - (now - ended))

        while left() > 0:
            if self._watchdog is not None:
                self._watchdog.notify()
            # Read again: the feed takes time too.
            remaining = left()
            if remaining <= 0 or exit_event.wait(min(remaining, WATCHDOG_FEED_PERIOD)):
                return

    @staticmethod
    def _arm_exit_deadline(exit_code):
        # Not for a dry run: it starts no worker, and an operator reading its
        # output through a pager must not lose the end of it to the deadline.
        if not dry_run():
            shutdown.arm_exit_deadline(exit_code)

    # Whether _begin_shutdown told the sender: once is enough.
    _sender_told = False

    def _begin_shutdown(self, exit_code):
        """What comes before any line of the shutdown, since a stdout nobody
        reads holds the thread that writes one (this one, not the sender)."""
        try:
            # Before anything that can wait: a stop's limit can end meanwhile.
            shutdown.decide(exit_code)
            if self.synchronizer is not None and not self._sender_told:
                # The last round's payload stays: a sender that comes free in
                # time gives it one attempt, then ends at the None. One told
                # later would take the oldest of the backlog.
                self.queue.keep_newest()
                self.synchronizer.stop()
                self.queue.put(None)
                self._sender_told = True
        finally:
            # Whatever is still running after shutdown.EXIT_TIMEOUT, the process
            # exits with exit_code (#284): a sender stuck in a response that
            # trickles in, MQTT's teardown, a write blocked on stdout. It writes
            # a line itself when no thread can be started for it.
            self._arm_exit_deadline(exit_code)

    def _cleanup(self, exit_code=0):
        self._begin_shutdown(exit_code)
        log("fivenines agent shutting down. Please wait...")
        # Stop every worker first, then wait for them under one deadline.
        # Each is a daemon thread (#287), so one still running is abandoned:
        # its upload in flight is lost, retried by the next agent for the log
        # bundles and image inventories (see shutdown.py).
        if self.log_uploader is not None:
            self.log_uploader.stop()
            self.log_queue.put(None)
        if self.image_inventory_uploader is not None:
            self.image_inventory_uploader.stop()
            self.image_inventory_queue.put(None)
        if self.apt_state_worker is not None:
            self.apt_state_worker.stop()
        if self.log_lines is not None:
            self.log_lines.stop()
        alive = shutdown.join_all(
            [
                self.synchronizer,
                self.log_uploader,
                self.image_inventory_uploader,
                self.apt_state_worker,
                self.log_lines,
            ]
        )
        if alive:
            log(
                "Still running at shutdown, abandoned: "
                + ", ".join(str(thread.name) for thread in alive),
                "info",
            )
        # Tear down the persistent MQTT clients (loop_stop + disconnect) so no
        # paho network threads leak past shutdown. No-op when MQTT was never
        # configured (the manager singleton is still None).
        shutdown_mqtt()
        # Never the interpreter's exit beside the daemon threads still
        # running (an abandoned worker, a call_bounded worker, a driver's
        # monitor thread): see shutdown.exit_now.
        shutdown.exit_now(exit_code)
        sys.exit(exit_code)  # reached only where exit_now is replaced (tests)
