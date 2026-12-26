"""The agent's side of auto-update (design: agent-auto-upgrade, step 1).

The agent decides nothing, downloads nothing and runs nothing for an update
(invariant I1). It relays a version string and reports on itself:

- `update_request` (config dir): the version the server's config asks for,
  written when it differs from the agent's own, removed when the config no
  longer asks for one. The updater (root) reads it as untrusted input.
- `progress` (config dir): after each completed collection tick, this
  process's PID, version, boot id, /proc/uptime, tick count and collection
  interval, so the updater can tell a new version that collects from one
  that crash-loops, on a clock no NTP step moves. A host the server's config
  disables collects nothing: each pass of its loop counts as an idle tick.
- `acked` (config dir): after each METRICS payload, whether the server
  answered it with a config object, and when not, the failure's class
  (`network` or `answer`). Never after the start-up get_config, which the
  server answers before ingesting anything.
- `agent.lock` (config dir): held for the agent's whole life, so two agents
  of one installation never run at once (I6), whatever started them.
- The `agent_update` payload block, built each tick from the updater's
  status file (root-written), null when no updater is installed.
- A user installation (fivenines_setup_user.sh) has no root updater: its
  updater is `<install dir>/fivenines_updater.sh`, run as the user, and
  nothing but the agent starts it (no timer, no path unit). The agent starts
  it, detached in a session of its own, when it writes a new request, and
  at its first loop pass, then hourly, while a request is there or the
  updater's journal is open (a run killed mid-way is reconciled by the next
  agent's start). The updater stops the agent with stop.sh and starts the
  new one with start.sh; the agent itself still decides nothing.

Every file the agent writes here goes through a temp file of its own and
os.replace, owner-only (the config-dir state file pattern). Nothing here is
written under --dry-run.
"""

import contextlib
import errno
import os
import re
import stat
import subprocess
import sys
import threading
import time

from fivenines_agent.debug import log
from fivenines_agent.env import config_dir, is_windows, restrict_to_owner
from fivenines_agent.state_file import replace_file
from fivenines_agent.subprocess_utils import get_clean_env

# The release grammar the server sends and the updater accepts: X.Y.Z, each
# part 0 or 1-4 digits without a leading zero. Never a pre-release.
VERSION_RE = re.compile(r"(0|[1-9][0-9]{0,3})(\.(0|[1-9][0-9]{0,3})){2}")
# The retry nonce (the permissions_recheck_token style).
RETRY_RE = re.compile(r"[A-Za-z0-9:._-]{1,64}")

REQUEST_FILE = "update_request"
PROGRESS_FILE = "progress"
ACKED_FILE = "acked"
LOCK_FILE = "agent.lock"
# How long start() waits for a predecessor to release agent.lock, and how
# often it looks: a stopping agent finishes its round first, and ends 45s
# after the signal at the latest (shutdown.STOP_TIMEOUT).
LOCK_WAIT = 120
LOCK_POLL_INTERVAL = 0.5

# The request is two key=value lines, well under this; the updater refuses
# anything at or over 256 bytes unread.
MAX_REQUEST_BYTES = 256
# The updater's status file is a dozen short key=value lines.
MAX_STATUS_BYTES = 4096

# Where each system updater keeps its status (design, "Files and ownership"
# and "Windows updater"). Only an agent using the installation's default
# config directory reads it: a user installation (its own CONFIG_DIR) has no
# system updater of its own (it reads its user updater's, status_path), and
# the Linux directory is root:fivenines 0750.
LINUX_STATUS_PATH = "/var/lib/fivenines-updater/status"
LINUX_DEFAULT_CONFIG_DIR = "/etc/fivenines_agent"

# A user installation's updater: its script and start.sh beside the agent's
# trees, its state (status, journal) in a directory of its own, its output
# appended to a log the agent rotates.
USER_UPDATER_SCRIPT = "fivenines_updater.sh"
USER_START_SCRIPT = "start.sh"
USER_STATE_DIR = "updater"
USER_STATUS_FILE = "status"
USER_JOURNAL_FILE = "journal"
USER_UPDATER_LOG = "updater.log"
USER_UPDATER_LOG_MAX = 1024 * 1024
# The updater's journal is a few key=value lines.
MAX_JOURNAL_BYTES = 4096
# Journal phases of a transaction still open (the updater's reconcile
# resumes or rolls it back); committed and rolled_back are open until their
# records are written (finished=1).
OPEN_PHASES = ("staged", "switching", "restarted", "rolling_back")
FINISHING_PHASES = ("committed", "rolled_back")
# How often the agent looks for work for the user updater (a request still
# there, an open journal), and the least time between two starts of it.
USER_UPDATER_RECHECK = 3600
USER_UPDATER_GAP = 60
# PyInstaller's own variables: inherited, they would make the new release's
# bootloader treat itself as a child of this one (and look for this one's
# files); dropped, and its environment reset asked for.
_PYINSTALLER_PREFIXES = ("_PYI_", "_MEIPASS")

UPDATER_KINDS = ("systemd", "openrc", "user", "windows")
RESULTS = (
    "in_progress",
    "installed",
    "kept_unconfirmed",
    "rolled_back",
    "refused",
    "failed",
)
# A reason is a word of the updater's closed vocabulary (signature, hash,
# below_high_water, ...): shipped when it has that shape, never free text.
REASON_RE = re.compile(r"[a-z][a-z_]{0,31}")
# At most this many versions in on_disk (the updater keeps the current one
# and two previous; room for a staged one and a margin). It names only what
# the updater would accept: a running release below its min_version is not in
# it.
MAX_ON_DISK = 8

SEND_OK = "ok"
SEND_NETWORK = "network"
SEND_ANSWER = "answer"
SEND_OUTCOMES = (SEND_OK, SEND_NETWORK, SEND_ANSWER)


def version_key(version):
    """Sort key of a VERSION_RE version."""
    return tuple(int(part) for part in version.split("."))


def _read_bounded(path, max_bytes, nofollow=True):
    """The bytes of `path`, or raise OSError / ValueError.

    The sudo_refusals reading rules: opened O_NONBLOCK (a FIFO would block a
    plain open, then its read), refused unless a regular file, and refused
    when longer than `max_bytes` (read at most one byte past it).
    """
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0)
    if nofollow:
        flags |= getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError("not a regular file")
        raw = os.read(fd, max_bytes + 1)
    finally:
        os.close(fd)
    if len(raw) > max_bytes:
        raise ValueError(f"over {max_bytes} bytes")
    return raw


def _parse_lines(raw):
    """{key: value} of `key=value` lines (ASCII; a line without '=' and a
    repeated key after its first are ignored)."""
    values = {}
    for line in raw.decode("ascii").splitlines():
        key, sep, value = line.partition("=")
        if sep and key not in values:
            values[key] = value
    return values


def write_state_file(path, content, unless=None):
    """Write `content` (ASCII) to `path` owner-only, through a temp file of
    this write's own then os.replace (state_file.replace_file): no torn file,
    and the updater (or the systemd path unit watching it) only ever sees a
    whole one. Returns True when written: not when `unless`, asked right before
    the file is replaced, answers true.

    The temp file is `.<name>.fivenines-tmp.XXXXXXXX`, a name in the agent's
    own namespace: the uninstallers' cleanup globs match that and nothing
    another program in a shared config directory would write. Bytes, never
    text mode: Windows' text mode would write CRLF, and the contract (and the
    read-back that keeps a restart from rewriting the request) is LF.
    """
    try:
        return replace_file(path, content.encode("ascii"), unless=unless)
    except (OSError, ValueError) as e:
        log(f"agent_update: cannot write {path}: {e}", "error")
        return False


def _remove(path):
    """Remove `path`; True when it is gone."""
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass
    except OSError as e:
        log(f"agent_update: cannot remove {path}: {e}", "error")
        return False
    return True


def boot_id():
    """This boot's id (Linux), or None."""
    try:
        raw = _read_bounded("/proc/sys/kernel/random/boot_id", 64, nofollow=False)
        value = raw.decode("ascii").strip()
    except (OSError, ValueError):
        return None
    return value if re.fullmatch(r"[0-9a-f-]{1,40}", value) else None


def uptime():
    """Seconds since boot from /proc/uptime (Linux), as written there, or None."""
    try:
        raw = _read_bounded("/proc/uptime", 128, nofollow=False)
        value = raw.decode("ascii").split()[0]
    except (OSError, ValueError, IndexError):
        return None
    return value if re.fullmatch(r"[0-9]{1,12}(\.[0-9]{1,3})?", value) else None


def _identity_lines(version):
    """The lines every health record starts with: who wrote it, and when."""
    lines = [f"pid={os.getpid()}", f"version={version}"]
    for key, value in (("boot_id", boot_id()), ("uptime", uptime())):
        if value is not None:
            lines.append(f"{key}={value}")
    lines.append(f"time={int(time.time())}")
    return lines


class UpdateRequest:
    """Relays config["agent_update"] to the updater through `update_request`.

    The thread that installs a config first removes a request which that config
    does not ask for (withdraw). The loop alone writes one, at its pass, for the
    config installed then (apply). Both under Synchronizer.config_lock, which
    holds everything here.

    While the file is being changed, what it holds is unknown: whatever is raised
    then, the next call reads it again."""

    def __init__(self, own_version, directory=None, stopping=lambda: False):
        self.own_version = own_version
        self._stopping = stopping
        self.path = os.path.join(directory or config_dir(), REQUEST_FILE)
        # What the file holds, None for no file; read on first use.
        self._current = None
        self._known = False
        self._last_invalid = None
        self._unsaid = None
        # Whether the config applied last asks for a request, and whether the
        # file holds anything else than what it asks for.
        self.asked = False
        self.leftover = False

    def _invalid(self, what):
        if what != self._last_invalid:
            self._last_invalid = self._unsaid = what

    def _say_invalid(self):
        """Once per change, and once the file is right."""
        what, self._unsaid = self._unsaid, None
        if what is not None:
            log(f"agent_update: ignoring the server's {what}", "error")

    def content_for(self, value):
        """The request file's content for config["agent_update"] = `value`,
        or None when no request should exist."""
        if value is None:
            return None
        if not isinstance(value, dict):
            self._invalid("agent_update (not an object)")
            return None
        version = value.get("version")
        if not isinstance(version, str) or VERSION_RE.fullmatch(version) is None:
            # Never the value itself: it is the server's, and lands in a log.
            self._invalid("agent_update version (not X.Y.Z)")
            return None
        retry = value.get("retry")
        if retry is not None and (
            not isinstance(retry, str) or RETRY_RE.fullmatch(retry) is None
        ):
            self._invalid("agent_update retry (not a nonce)")
            retry = None
        if version == self.own_version:
            return None
        return f"version={version}\nretry={retry or ''}\n"

    def _read_current(self):
        try:
            raw = _read_bounded(self.path, MAX_REQUEST_BYTES)
            return raw.decode("ascii")
        except FileNotFoundError:
            return None
        except (OSError, ValueError) as e:
            # Not something this agent wrote: rewrite or remove it.
            log(f"agent_update: unexpected {self.path}: {e}", "debug")
            return ""

    def held(self):
        """What the request file holds, None for no file; read once. One that
        cannot be read is there: "", which no config asks for."""
        if not self._known:
            self._current = self._read_current()
            self._known = True
        return self._current

    def withdraw(self, config):
        """Remove a request for a version this config does not ask for. One for
        the same version with another nonce stays: apply replaces it in one go.
        Returns what the config asks for, None for nothing."""
        wanted = self.content_for(config.get("agent_update"))
        held = self.held()
        if held is not None and (
            wanted is None or held.split("\n")[0] != wanted.split("\n")[0]
        ):
            self._known = False
            if _remove(self.path):
                self._current, self._known = None, True
        self._say_invalid()
        return wanted

    def apply(self, config):
        """The loop's: write or remove the request for this config; True when a
        new request was written. The agent's defaults, before any answer of
        the server, change nothing: they have no agent_update. After three
        refusals, or a config of the server without `enabled`, it is there,
        null (Synchronizer): no request."""
        if not isinstance(config, dict) or (
            config.get("enabled") is None and "agent_update" not in config
        ):
            return False
        wanted = self.withdraw(config)
        self.asked = wanted is not None
        written = wanted not in (None, self.held()) and self._write(wanted)
        self.leftover = self.held() not in (None, wanted)
        return written

    def _write(self, wanted):
        self._known = False
        # Never written once the agent stops: that one is the next agent's.
        if not write_state_file(self.path, wanted, unless=self._stopping):
            return False
        self._current, self._known = wanted, True
        log(f"agent_update: requested {wanted.splitlines()[0]}", "info")
        return True


class HealthRecords:
    """Writes `progress` (main loop) and `acked` (synchronizer thread)."""

    def __init__(self, own_version, directory=None):
        self.own_version = own_version
        directory = directory or config_dir()
        self.progress_path = os.path.join(directory, PROGRESS_FILE)
        self.acked_path = os.path.join(directory, ACKED_FILE)
        self.ticks = 0
        self.idle_ticks = 0
        self._sends = {outcome: 0 for outcome in SEND_OUTCOMES}
        self._lock = threading.Lock()

    def tick_completed(self, interval):
        """A collection tick ended with its payload queued. `interval` is the
        collection interval it ran under (the updater's health timeout is
        3 of them, at least 5 minutes)."""
        self.ticks += 1
        self._write_progress(interval)

    def tick_idle(self, interval):
        """A pass of the loop for a host the server's config disables: no
        collection to judge, but the loop runs (the updater keeps a version
        such a host runs, unconfirmed, rather than rolling it back)."""
        self.idle_ticks += 1
        self._write_progress(interval)

    def _write_progress(self, interval):
        lines = _identity_lines(self.own_version)
        lines.append(f"ticks={self.ticks}")
        lines.append(f"idle_ticks={self.idle_ticks}")
        lines.append(f"interval={max(1, int(interval))}")
        write_state_file(self.progress_path, "\n".join(lines) + "\n")

    def metrics_sent(self, outcome):
        """A metrics payload was answered with a config (SEND_OK), or its
        send failed with a SEND_NETWORK or SEND_ANSWER class error."""
        with self._lock:
            self._sends[outcome] += 1
            lines = _identity_lines(self.own_version)
            lines += [f"{name}={self._sends[name]}" for name in SEND_OUTCOMES]
            lines.append(f"last={outcome}")
            write_state_file(self.acked_path, "\n".join(lines) + "\n")


def _owned(path, uid, kind):
    """Is `path` itself (never followed) of type `kind` and `uid`'s?"""
    try:
        st = os.lstat(path)
    except OSError:
        return False
    return kind(st.st_mode) and st.st_uid == uid


def _is_user_install(directory):
    """Is `directory` a user installation of this process's user: a
    directory of theirs holding their fivenines_updater.sh and start.sh?"""
    uid = os.getuid()
    return _owned(directory, uid, stat.S_ISDIR) and all(
        _owned(os.path.join(directory, name), uid, stat.S_ISREG)
        for name in (USER_UPDATER_SCRIPT, USER_START_SCRIPT)
    )


def user_install_dir(executable=None):
    """The user installation this agent runs from, or None.

    Found from the binary itself (resolved: start.sh runs it through the
    `current` link): `<install>/releases/<dir>/<binary>/<binary>`, or the
    layout before the user updater, `<install>/<binary>/<binary>`. Never on
    Windows nor from source (only a release binary runs from an
    installation), and only a directory of this user's holding their
    updater and start.sh: a system installation's are root's.
    """
    if is_windows() or (executable is None and not getattr(sys, "frozen", False)):
        return None
    tree = os.path.dirname(
        os.path.dirname(os.path.realpath(executable or sys.executable))
    )
    candidates = [tree]
    if os.path.basename(os.path.dirname(tree)) == "releases":
        candidates.insert(0, os.path.dirname(os.path.dirname(tree)))
    for candidate in candidates:
        if _is_user_install(candidate):
            return candidate
    return None


def user_journal_open(install):
    """Is the user updater's journal in `install` open (a transaction its
    reconcile must resume, roll back or finish)? An unreadable journal is
    left to the updater, which reads it as its own."""
    path = os.path.join(install, USER_STATE_DIR, USER_JOURNAL_FILE)
    try:
        values = _parse_lines(_read_bounded(path, MAX_JOURNAL_BYTES))
    except FileNotFoundError:
        return False
    except (OSError, ValueError):
        return True
    phase = values.get("phase")
    if phase in OPEN_PHASES:
        return True
    return phase in FINISHING_PHASES and values.get("finished") != "1"


class UserUpdater:
    """Starts a user installation's updater (`--once`), detached.

    When asked (a new request written), and when the hourly look finds work
    (a request still there, an open journal; the first look is at the
    agent's first loop pass, so a run killed mid-way is reconciled at the
    next start). A request is work only while a config of the server asks for
    one, and nothing starts while the file holds anything else. Never while
    the one started last still runs, nor twice within USER_UPDATER_GAP
    seconds. The updater takes its own lock and decides everything; the agent
    only starts it.
    """

    def __init__(
        self, install, request_path, clock=time.monotonic, stopping=lambda: False
    ):
        self.install = install
        self.request_path = request_path
        self.script = os.path.join(install, USER_UPDATER_SCRIPT)
        self.log_path = os.path.join(install, USER_UPDATER_LOG)
        self._clock = clock
        self._stopping = stopping
        self._child = None
        self._wanted = False
        self._asked = False
        self._looked_at = None
        self._started_at = None

    def _has_work(self):
        if self._asked and os.path.lexists(self.request_path):
            return True
        return user_journal_open(self.install)

    def poll(self, request_written=False, asked=True, leftover=False):
        """One look, each loop pass; True when the updater was started. *asked*
        and *leftover*: UpdateRequest's, as of this pass."""
        now = self._clock()
        if asked != self._asked:
            # A request already there is work from now on, or no longer is.
            self._asked = asked
            self._wanted = False
            self._looked_at = None
        # Reaped as soon as it ended, whatever else this pass does: never a
        # zombie left until the next request.
        if self._child is not None and self._child.poll() is not None:
            self._child = None
        if leftover:
            return False
        if request_written:
            self._wanted = True
        if self._looked_at is None or now - self._looked_at >= USER_UPDATER_RECHECK:
            self._looked_at = now
            if self._has_work():
                self._wanted = True
        if not self._wanted:
            return False
        if self._child is not None:
            return False
        if self._started_at is not None and now - self._started_at < USER_UPDATER_GAP:
            return False
        self._started_at = now
        if not self._start():
            return False
        self._wanted = False
        return True

    def _open_log(self):
        """The updater's log, appended to (rotated once past its size)."""
        with contextlib.suppress(OSError):
            if os.lstat(self.log_path).st_size > USER_UPDATER_LOG_MAX:
                os.replace(self.log_path, self.log_path + ".1")
        flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND
        flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
        # Non-blocking for the open: a FIFO there would otherwise hold the
        # collection loop until something reads it.
        nonblock = getattr(os, "O_NONBLOCK", 0)
        fd = os.open(self.log_path, flags | nonblock, 0o600)
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
                raise OSError(errno.EINVAL, "not a regular file of its own")
            if nonblock:  # no O_NONBLOCK (Windows), no os.set_blocking (3.11)
                os.set_blocking(fd, True)
        except OSError:
            os.close(fd)
            raise
        return fd

    def _start(self):
        env = get_clean_env()
        for key in [k for k in env if k.startswith(_PYINSTALLER_PREFIXES)]:
            del env[key]
        env["PYINSTALLER_RESET_ENVIRONMENT"] = "1"
        # Before the log, which would be rotated and opened for nothing.
        if self._stopping():
            return False
        try:
            log_fd = self._open_log()
        except OSError as e:
            log(f"agent_update: cannot open {self.log_path}: {e}", "error")
            return False
        try:
            # Asked last too: that opening can take time. The next agent looks
            # for the same work at its first pass.
            if self._stopping():
                return False
            # A session of its own: the updater stops this agent, and must
            # outlive it. No terminal, no input.
            self._child = subprocess.Popen(
                ["/bin/sh", self.script, "--once"],
                cwd=self.install,
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=log_fd,
                stderr=log_fd,
                close_fds=True,
                start_new_session=True,
            )
        except OSError as e:
            log(f"agent_update: cannot start the updater: {e}", "error")
            return False
        finally:
            os.close(log_fd)
        log("agent_update: started the updater", "info")
        return True


def status_path(directory=None, install=None):
    """The updater status file the agent of config directory `directory`
    (default: config_dir()) reads, or None (no updater can serve this
    installation). Both sides resolved (realpath), so a trailing slash, a
    `..` or a symbolic link never decides which installation the root
    updater's status is reported for. A user installation (`install`, see
    user_install_dir) reads its own updater's."""
    directory = os.path.realpath(directory or config_dir())
    if is_windows():
        program_data = os.environ.get("ProgramData", r"C:\ProgramData")
        default = os.path.realpath(os.path.join(program_data, "fivenines_agent"))
        if os.path.normcase(directory) != os.path.normcase(default):
            return None
        return os.path.join(program_data, "fivenines_updater", "status")
    if directory == os.path.realpath(LINUX_DEFAULT_CONFIG_DIR):
        return LINUX_STATUS_PATH
    if install is not None:
        return os.path.join(install, USER_STATE_DIR, USER_STATUS_FILE)
    return None


def _version_or_none(value):
    if isinstance(value, str) and VERSION_RE.fullmatch(value):
        return value
    return None


def _age(stamp, now):
    """Whole seconds since the epoch time `stamp` (a decimal string), or
    None when absent, malformed or in the future (a clock step)."""
    if not isinstance(stamp, str) or not re.fullmatch(r"[0-9]{1,12}", stamp):
        return None
    age = int(now) - int(stamp)
    return age if age >= 0 else None


def _error_block(error):
    return {
        "updater": None,
        "updater_version": None,
        "enabled": False,
        "last_run_age_s": None,
        "high_water": None,
        "min_version": None,
        "on_disk": [],
        "last": None,
        "error": error,
    }


def updater_status(path=None, now=None, directory=None, install=None):
    """The `agent_update` payload block, from the updater's status file.

    None when no updater is installed (no status file): the server never
    targets such a host. A status file that exists but cannot be read as the
    updater writes it is a block with `error` set (unreadable, not_regular,
    too_large, malformed) and `enabled` false, so the server sends no target
    and can say why.
    """
    path = path if path is not None else status_path(directory, install)
    if path is None:
        return None
    now = time.time() if now is None else now
    try:
        raw = _read_bounded(path, MAX_STATUS_BYTES)
    except (FileNotFoundError, NotADirectoryError):
        return None
    except OSError as e:
        log(f"agent_update: cannot read {path}: {e}", "debug")
        return _error_block("unreadable")
    except ValueError as e:
        log(f"agent_update: refusing {path}: {e}", "debug")
        return _error_block("not_regular" if "regular" in str(e) else "too_large")
    try:
        values = _parse_lines(raw)
    except UnicodeDecodeError:
        return _error_block("malformed")
    updater = values.get("updater")
    if updater not in UPDATER_KINDS or values.get("enabled") not in ("0", "1"):
        return _error_block("malformed")
    on_disk = sorted(
        {v for v in values.get("on_disk", "").split() if VERSION_RE.fullmatch(v)},
        key=version_key,
    )[-MAX_ON_DISK:]
    last = None
    result = values.get("last_result")
    if result in RESULTS:
        reason = values.get("last_reason")
        last = {
            "version": _version_or_none(values.get("last_version")),
            "from": _version_or_none(values.get("last_from")),
            "result": result,
            "reason": reason if reason and REASON_RE.fullmatch(reason) else None,
            "age_s": _age(values.get("last_at"), now),
        }
    return {
        "updater": updater,
        "updater_version": _version_or_none(values.get("updater_version")),
        "enabled": values["enabled"] == "1",
        "last_run_age_s": _age(values.get("last_run"), now),
        "high_water": _version_or_none(values.get("high_water")),
        "min_version": _version_or_none(values.get("min_version")),
        "on_disk": on_disk,
        "last": last,
        "error": None,
    }


def acquire_agent_lock(directory=None, wait=0):
    """Take `agent.lock` for this process's life.

    Returns ("held", fd) once taken (keep the fd open: closing it releases
    the lock), ("busy", None) when another process still holds it after
    `wait` seconds, or ("error", None) when the lock file cannot be opened or
    locked for another reason (an unwritable config directory): the agent
    then runs without it, as before, rather than not at all. The descriptor
    is not inherited by the agent's children (PEP 446), so a sudo or smartctl
    child never keeps it.

    The wait covers a predecessor still exiting: a stop that does not wait
    for it (Synology's start-stop-status, UNRAID's boot script, an operator's
    kill then start) would otherwise start an agent that exits at once, with
    no supervisor to start it again.
    """
    path = os.path.join(directory or config_dir(), LOCK_FILE)
    flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
    flags |= getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags, 0o600)
    except OSError as e:
        log(f"agent_update: cannot open {path}: {e}", "error")
        return "error", None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError("not a regular file")
    except (OSError, ValueError) as e:
        os.close(fd)
        log(f"agent_update: cannot lock {path}: {e}", "error")
        return "error", None
    # Owner-only even when the file was there before (os.open's mode applies
    # only at creation); a refused fchmod (an SELinux module older than 1.4)
    # still leaves the lock worth taking.
    with contextlib.suppress(OSError):
        restrict_to_owner(fd)
    deadline = time.monotonic() + wait
    waiting = False
    while True:
        try:
            _lock_fd(fd)
            return "held", fd
        except OSError as e:
            if not _held_elsewhere(e):
                os.close(fd)
                log(f"agent_update: cannot lock {path}: {e}", "error")
                return "error", None
        if time.monotonic() >= deadline:
            os.close(fd)
            return "busy", None
        if not waiting:
            waiting = True
            log(f"agent_update: {path} is held; waiting up to {wait}s", "info")
        time.sleep(LOCK_POLL_INTERVAL)


# What msvcrt.locking raises for a lock held by another process.
_WINDOWS_BUSY_ERRNOS = (errno.EACCES, getattr(errno, "EDEADLOCK", errno.EDEADLK))


def _held_elsewhere(error):
    """True when `error` from _lock_fd means another process holds the lock:
    flock's EWOULDBLOCK (a BlockingIOError), or msvcrt.locking's EACCES or
    EDEADLOCK. flock never reports a held lock as EACCES: on Linux that is a
    refusal (a security module), which must read as "cannot lock" and run
    without it, never as "busy", which would exit 1 at every restart."""
    if isinstance(error, BlockingIOError):
        return True
    return is_windows() and error.errno in _WINDOWS_BUSY_ERRNOS


def _lock_fd(fd):
    """An exclusive, non-blocking lock on `fd` for the process's life."""
    if is_windows():
        import msvcrt

        msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)  # type: ignore[attr-defined]  # diff-guard-ok: mypy runs on Linux, whose msvcrt stub lacks LK_NBLCK
    else:
        import fcntl

        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
