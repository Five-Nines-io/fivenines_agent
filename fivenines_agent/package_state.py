"""The package-state worker: which reader posts to /apt_state (DNF.3,
fivenines_server#3246).

apt_state.AptStateWorker reads apt; PackageStateWorker is the same worker
(endpoint, hash keys, schedule, the four messages) with a reader chosen per
read by `choose`:

- under the top-level `apk` key, on Alpine (os-release ID alone): the apk
  reader (apk_state), or an `unavailable` naming apk; without that key an
  Alpine host reads as it did before the reader;
- else apt-get on PATH and the top-level `apt` key: the apt reader, its payload
  byte for byte as before (A2: the apt pick is unchanged);
- else, under the top-level `dnf` key (E1), on a Red Hat-like system: the dnf
  reader (dnf_state), every message naming its manager (E26);
- else, under the top-level `yum` key (Y2), on a yum release of the yum
  reader's set (yum_state.runs_on, Y34): the yum reader (yum_state), or an
  `unavailable` naming yum with its reason (`root`, `not_found`, Y20);
- else an `unavailable` once a day, naming `dnf` or `yum` only under the
  `dnf` key (A1: without it, exactly 1.24.3's message).

A reader beside apt's is a module in READERS, keyed by its manager word,
offering `collect(checks, version)`, `naming(version)` and its
`RepositoryChecks`: a third manager plugs in there.
"""

import os
import time

from fivenines_agent import (
    apk_events,
    apk_state,
    apt_state,
    dnf_events,
    dnf_state,
    yum_state,
)
from fivenines_agent.apt_state import AptStateWorker, apt_requested
from fivenines_agent.debug import log
from fivenines_agent.env import config_dir

READERS = {
    apk_state.MANAGER: apk_state,
    dnf_state.MANAGER: dnf_state,
    yum_state.MANAGER: yum_state,
}


def requested(config):
    """Whether config asks for a package-state read at all (A3)."""
    return (
        apt_requested(config)
        or dnf_state.dnf_requested(config)
        or yum_state.yum_requested(config)
        or apk_state.apk_requested(config)
    )


def choose(config):
    """What this read is: ("apt", None) the apt reader; (manager, version) a
    reader of READERS; ("unavailable", manager or None, or the yum or apk
    reader's {manager, [reason]}); ("error", version, or {manager} of the yum
    reader under `yum` without `dnf`, of the apk reader where apk is on PATH)
    when the os-release file cannot be read; None when there is nothing to
    post (only `dnf`, `yum` or `apk` asked of a host they do not read).
    Alpine under `apk` first, then Y43's order: apt-get, then os-release;
    `yum` changes only a release of the yum reader's set."""
    apt = apt_requested(config)
    dnf = dnf_state.dnf_requested(config)
    yum = yum_state.yum_requested(config)
    if apk_state.apk_requested(config):
        read = apk_state.choice(dnf_state.read_os_release())
        if read is not None:
            return read
    if not (apt or dnf or yum):
        return None
    if apt_state.apt_available():
        return ("apt", None) if apt else None
    if dnf or yum:
        # One os-release read for dnf's detection and yum's choice: a second
        # read failing could turn a yum host into an unavailable.
        osr = dnf_state.read_os_release()
        found = dnf_state.detect(osr)
        if found is not None:
            manager, version = found
            if yum and manager == yum_state.MANAGER:
                read = yum_state.choice(osr)
                if read is not None:
                    return read
            if dnf:
                if manager == "error" or version is not None:
                    return (manager, version)
                return ("unavailable", manager)
            if manager == "error":
                # `yum` asked here (`dnf` returned above): the system
                # unknown, an error naming yum keeps what the server stored,
                # an unavailable would clear it.
                return ("error", yum_state.naming())
    return ("unavailable", None) if (apt or dnf) else None


def _os_release_error(detail):
    """The read cannot tell which system this is: an error (it keeps what
    the server stored), never an `unavailable` (it clears it). detail: dnf's
    version, or the yum or apk reader's naming."""
    naming = detail if isinstance(detail, dict) else dnf_state.naming(detail)
    return {"status": "error", "reason": "command_failed", **naming}


def _unavailable_message(detail):
    message = {"status": "unavailable"}
    if isinstance(detail, dict):
        message.update(detail)
    elif detail is not None:
        message["manager"] = detail
    return message


def _asked(detail):
    """What config key the unavailable `detail` answers."""
    if isinstance(detail, dict):
        return READERS[detail["manager"]].requested
    if detail is None:
        # 1.24.3's reasonless unavailable answers `apt` or `dnf`, never
        # `yum` alone.
        return _apt_or_dnf
    return dnf_state.dnf_requested


def _apt_or_dnf(config):
    return apt_requested(config) or dnf_state.dnf_requested(config)


def _reader_of(choice):
    """The reader key whose appearance moves this choice's schedule."""
    kind, detail = choice
    if isinstance(detail, dict):
        return detail["manager"]
    if kind in (yum_state.MANAGER, apk_state.MANAGER):
        return kind
    return "apt" if kind == "apt" else "dnf"


def _reader_options(manager, config):
    """What the read answers beside step 1: the dnf reader's step 2 under the
    top-level `dnf_pending` key (G1), its step 3 under `dnf_events` (G2);
    the apk reader's
    history under `apk_events`; the yum reader takes nothing (Y46)."""
    options = {}
    if manager == dnf_state.MANAGER:
        if dnf_state.pending_requested(config):
            options["pending"] = True
        if dnf_state.events_requested(config):
            options["events"] = True
    if manager == apk_state.MANAGER and apk_state.events_requested(config):
        options["events"] = True
    return options


def apk_events_log(newest=False):
    """The apk reader's history, beside the agent's own files."""
    path = os.path.join(config_dir(), apk_events.STATE_FILE)
    return apk_events.ApkEvents(path, newest=newest)


def events_log(version, cursor_path=None, newest=False):
    """Step 3's reader for this dnf version."""
    source = dnf_events.Dnf5History if version == 5 else dnf_events.DnfRpmLog
    return source(cursor_path=cursor_path, newest=newest)


def _collect_options(options, log_for):
    """collect()'s keyword arguments for options: `events` becomes the
    reader log_for() returns."""
    kwargs = dict(options)
    if kwargs.pop("events", False):
        kwargs["events"] = log_for()
    return kwargs


def _dry_run_events(manager, version):
    if manager == apk_state.MANAGER:
        return apk_events_log(newest=True)
    return events_log(version, newest=True)


def dry_run_payload(journal_readable, config=None):
    """--dry-run: one read of the chosen reader, printed with the tick's
    data: apt's dry run, or the dnf, yum or apk reader with the dry run's check
    budget (the dnf reader's step 2 too under `dnf_pending`, and under
    `dnf_events` its step 3's last transactions, no cursor read or
    written)."""
    choice = choose(config if config is not None else {"apt": True})
    if choice is None:
        return None
    kind, detail = choice
    if kind == "apt":
        return apt_state.dry_run_payload(journal_readable)
    if kind == "unavailable":
        return _unavailable_message(detail)
    if kind == "error":
        return _os_release_error(detail)
    reader = READERS[kind]
    return reader.collect(
        reader.RepositoryChecks(),
        detail,
        check_budget=apt_state.DRY_RUN_CHECK_BUDGET,
        **_collect_options(
            _reader_options(kind, config), lambda: _dry_run_events(kind, detail)
        ),
    )


class PackageStateWorker(AptStateWorker):
    """AptStateWorker reading the package manager `choose` names."""

    def __init__(self, send_fn):
        super().__init__(send_fn)
        self._reader_checks = {}
        self._apt = False
        self._dnf = False
        self._yum = False
        self._apk = False
        self._dnf_pending = False
        self._dnf_events = False
        self._apk_events = False
        self._unavailable_last = None
        # The history's reader: apk's, or step 3's per dnf version (one cursor
        # file: a cursor of the other version is ignored), and the one this
        # cycle's read used.
        self._events_logs = {}
        self._events_used = None

    def update(self, config, journal_readable):
        """AptStateWorker.update, and a read at once when the key of the
        reader this host gets appears (for the dnf reader, `dnf_pending` and
        `dnf_events` too: its step 2 sections, its step 3 events, at once):
        one wake per update."""
        enabled = requested(config)
        apt = apt_requested(config)
        dnf = dnf_state.dnf_requested(config)
        yum = yum_state.yum_requested(config)
        apk = apk_state.apk_requested(config)
        pending = dnf_state.pending_requested(config)
        events = dnf_state.events_requested(config)
        history = apk_state.events_requested(config)
        with self._lock:
            self._config = config
            self._journal_readable = bool(journal_readable)
            newly = enabled and not self._enabled
            self._enabled = enabled
            newly_apt = apt and not self._apt
            newly_dnf = dnf and not self._dnf
            newly_yum = yum and not self._yum
            newly_apk = (apk and not self._apk) or (history and not self._apk_events)
            newly_pending = pending and not self._dnf_pending
            newly_events = events and not self._dnf_events
            self._apt, self._dnf, self._yum, self._apk = apt, dnf, yum, apk
            self._dnf_pending = pending
            self._dnf_events = events
            self._apk_events = history
            if newly:
                self._next_run = 0.0
                self._wakes += 1
        newly_dnf = newly_dnf or newly_pending or newly_events
        if not newly and (newly_apt or newly_dnf or newly_yum or newly_apk):
            choice = choose(config)
            if choice is None:
                return
            # A host keeps its schedule when a key of another reader appears
            # (A2: an apt host when only `dnf` appears).
            appeared = {
                "apt": newly_apt,
                "dnf": newly_dnf,
                "yum": newly_yum,
                "apk": newly_apk,
            }
            if not appeared[_reader_of(choice)]:
                return
            with self._lock:
                # A server that starts reading its payloads gets one at once.
                self._next_run = 0.0
                self._wakes += 1
        elif not newly:
            return
        self._wake.set()

    def _still_asked(self, asked):
        """False when the worker stopped, or the latest config no longer asks
        what this read answers (asked(config)): post nothing."""
        with self._lock:
            latest = self._config
        return not self._stop_event.is_set() and asked(latest)

    def _same_choice(self, choice, wakes):
        """False when a config wake landed during the read or the recheck
        (the wake reads again), or the latest config does not choose this
        read's own unavailable again: a stale unavailable would clear what
        the server stored."""
        with self._lock:
            latest = self._config
        now = choose(latest)
        with self._lock:
            woken = self._wakes != wakes
        return not woken and now == choice

    def message(self, config, journal_readable):
        with self._lock:
            wakes = self._wakes
        choice = choose(config)
        if choice is None:
            return None
        kind, detail = choice
        if kind == "apt":
            message = super().message(config, journal_readable)
            if message is not None and not self._still_asked(apt_requested):
                # `apt` withdrawn during the read: post nothing.
                return None
            return message
        if kind == "unavailable":
            # Detection takes time: the key withdrawn, or the worker stopped,
            # meanwhile posts nothing (an unavailable clears what the server
            # stored). A manager is named only under `dnf` (A1), under `yum`
            # with its reason (Y20), or under `apk`.
            if not self._still_asked(_asked(detail)):
                return None
            if not self._same_choice(choice, wakes):
                return None
            if not self._still_asked(_asked(detail)):
                # Withdrawn, or the worker stopped, during the recheck (a
                # withdrawal is no wake).
                return None
            return self._unavailable(_unavailable_message(detail))
        if kind == "error":
            asked = (
                _asked(detail) if isinstance(detail, dict) else dnf_state.dnf_requested
            )
            if not self._still_asked(asked):
                return None
            log("package_state: the os-release file cannot be read", "error")
            return _os_release_error(detail)
        return self._read(kind, detail, config)

    def _unavailable(self, message):
        """message once a day, at once when it changed (a manager named
        since the last one sent)."""
        if message != self._unavailable_last:
            self._unavailable_last = message
            self._unavailable_sent_at = None
        sent = self._unavailable_sent_at
        if (
            sent is not None
            and time.monotonic() - sent < apt_state.UNAVAILABLE_INTERVAL
        ):
            return None
        return message

    def _events_log(self, version, manager=dnf_state.MANAGER):
        if manager == apk_state.MANAGER:
            if manager not in self._events_logs:
                self._events_logs[manager] = apk_events_log()
            return self._events_logs[manager]
        log_ = self._events_logs.get(version)
        if log_ is None:
            log_ = self._events_logs[version] = events_log(
                version, os.path.join(config_dir(), dnf_events.CURSOR_FILE)
            )
        return log_

    def cycle(self, config, journal_readable):
        self._events_used = None
        for log_ in self._events_logs.values():
            log_.more = False
        return super().cycle(config, journal_readable)

    def _draining(self):
        """apt's drain, or step 3's: the last acknowledged read was cut."""
        used = self._events_used
        return super()._draining() or (used is not None and used.more)

    def _acknowledge(self, message, response):
        """apt's dpkg events, and step 3's: only a dnf or apk message carrying a
        hash (full or unchanged) from a read that ran step 3, answered
        `package_events: "stored"`, moves its cursor."""
        super()._acknowledge(message, response)
        used = self._events_used
        if (
            used is not None
            and "hash" in message
            and message.get("manager") in (dnf_state.MANAGER, apk_state.MANAGER)
            and dnf_events.acknowledged(response)
        ):
            used.commit()

    def _read(self, manager, version, config):
        reader = READERS[manager]
        checks = self._reader_checks.get(manager)
        if checks is None:
            checks = self._reader_checks[manager] = reader.RepositoryChecks()
        options = _reader_options(manager, config)
        payload = reader.collect(
            checks,
            version,
            **_collect_options(options, lambda: self._events_log(version, manager)),
        )
        with self._lock:
            enabled = self._enabled
            latest = self._config
        if self._stop_event.is_set() or not enabled:
            return None
        if not reader.requested(latest):
            # The reader's key withdrawn during the read: post nothing.
            return None
        if _reader_options(manager, latest) != options:
            # What the read answers changed during it (`dnf_pending` withdrawn
            # or given): post nothing and read again at once.
            with self._lock:
                self._next_run = 0.0
                self._wakes += 1
            self._wake.set()
            return None
        if payload["status"] == "unavailable":
            # The reader cannot read this host's manager (a dnf5 without
            # JSON): once a day, like a host with none.
            return self._unavailable(payload)
        self._unavailable_sent_at = None
        if payload["status"] != "ok":
            log(f"package_state: {manager} read failed: {payload['reason']}", "error")
            return payload
        if "package_events" in payload:
            self._events_used = self._events_log(version, manager)
        # Never the unchanged ping while events are pending (apt's rule):
        # the payload stored under that hash may have carried them to a
        # server that did not store them.
        if (
            payload["hash"] == config.get("apt_state_hash")
            and apt_state.sections_stored(payload, config)
            and not payload.get("package_events")
        ):
            return {
                "hash": payload["hash"],
                "unchanged": True,
                **reader.naming(version),
            }
        return apt_state.unchanged_sections(payload, config)
