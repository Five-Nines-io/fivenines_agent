"""The package-state worker: which reader posts to /apt_state (DNF.3,
fivenines_server#3246).

apt_state.AptStateWorker reads apt; PackageStateWorker is the same worker
(endpoint, hash keys, schedule, the four messages) with a reader chosen per
read by `choose`:

- apt-get on PATH and the top-level `apt` key: the apt reader, its payload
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

import time

from fivenines_agent import apt_state, dnf_state, yum_state
from fivenines_agent.apt_state import AptStateWorker, apt_requested
from fivenines_agent.debug import log

READERS = {dnf_state.MANAGER: dnf_state, yum_state.MANAGER: yum_state}


def requested(config):
    """Whether config asks for a package-state read at all (A3)."""
    return (
        apt_requested(config)
        or dnf_state.dnf_requested(config)
        or yum_state.yum_requested(config)
    )


def choose(config):
    """What this read is: ("apt", None) the apt reader; (manager, version) a
    reader of READERS; ("unavailable", manager or None, or the yum reader's
    {manager, reason}); ("error", version, or {manager: "yum"} under `yum`
    without `dnf`) when the os-release file cannot be read; None when there is nothing to post (only `dnf` or `yum` asked
    of a host apt reads). The order is Y43's: apt-get first, then
    os-release; `yum` changes only a release of the yum reader's set."""
    apt = apt_requested(config)
    dnf = dnf_state.dnf_requested(config)
    yum = yum_state.yum_requested(config)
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
    version, or the yum reader's naming under `yum` alone."""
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
        return yum_state.yum_requested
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
    if kind == yum_state.MANAGER or isinstance(detail, dict):
        return "yum"
    return "apt" if kind == "apt" else "dnf"


def _reader_options(manager, config):
    """What collect() takes beside checks and version: the dnf reader's step
    2 under the top-level `dnf_pending` key (G1); the yum reader takes
    nothing."""
    if manager == dnf_state.MANAGER and dnf_state.pending_requested(config):
        return {"pending": True}
    return {}


def dry_run_payload(journal_readable, config=None):
    """--dry-run: one read of the chosen reader, printed with the tick's
    data: apt's dry run, or the dnf or yum reader with the dry run's check
    budget (the dnf reader's step 2 too under `dnf_pending`)."""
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
        **_reader_options(kind, config),
    )


class PackageStateWorker(AptStateWorker):
    """AptStateWorker reading the package manager `choose` names."""

    def __init__(self, send_fn):
        super().__init__(send_fn)
        self._reader_checks = {}
        self._apt = False
        self._dnf = False
        self._yum = False
        self._dnf_pending = False
        self._unavailable_last = None

    def update(self, config, journal_readable):
        """AptStateWorker.update, and a read at once when the key of the
        reader this host gets appears (for the dnf reader, `dnf_pending` too:
        its step 2 sections at once): one wake per update."""
        enabled = requested(config)
        apt = apt_requested(config)
        dnf = dnf_state.dnf_requested(config)
        yum = yum_state.yum_requested(config)
        pending = dnf_state.pending_requested(config)
        with self._lock:
            self._config = config
            self._journal_readable = bool(journal_readable)
            newly = enabled and not self._enabled
            self._enabled = enabled
            newly_apt = apt and not self._apt
            newly_dnf = dnf and not self._dnf
            newly_yum = yum and not self._yum
            newly_pending = pending and not self._dnf_pending
            self._apt, self._dnf, self._yum = apt, dnf, yum
            self._dnf_pending = pending
            if newly:
                self._next_run = 0.0
                self._wakes += 1
        newly_dnf = newly_dnf or newly_pending
        if not newly and (newly_apt or newly_dnf or newly_yum):
            choice = choose(config)
            if choice is None:
                return
            # A host keeps its schedule when a key of another reader appears
            # (A2: an apt host when only `dnf` appears).
            appeared = {"apt": newly_apt, "dnf": newly_dnf, "yum": newly_yum}
            if not appeared[_reader_of(choice)]:
                return
            with self._lock:
                # A server that starts reading rpm payloads gets one at once.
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
            # stored). A manager is named only under `dnf` (A1), or under
            # `yum` with its reason (Y20).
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
                yum_state.yum_requested
                if isinstance(detail, dict)
                else dnf_state.dnf_requested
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

    def _read(self, manager, version, config):
        reader = READERS[manager]
        checks = self._reader_checks.get(manager)
        if checks is None:
            checks = self._reader_checks[manager] = reader.RepositoryChecks()
        options = _reader_options(manager, config)
        payload = reader.collect(checks, version, **options)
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
        if payload["hash"] == config.get(
            "apt_state_hash"
        ) and apt_state.sections_stored(payload, config):
            return {
                "hash": payload["hash"],
                "unchanged": True,
                **reader.naming(version),
            }
        return apt_state.unchanged_sections(payload, config)
