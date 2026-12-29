"""dnf package state, step 1 (DNF.3, fivenines_server#3246, epic #3245).

What the host's dnf says about its repositories, its refreshes, its
exclusions and its reboot, read as the unprivileged agent user: never root,
never sudo, never a metadata refresh, never dnf's lock. The design is the
server repo's docs/designs/package-updates-rpm.md (Agent section, Probe
Results and its Eng Review decisions E1 to E39, which override earlier text).

The reader of the package-state worker (apt_state.AptStateWorker) on a Red
Hat-like system (/etc/os-release naming rhel, fedora, centos or amzn) with no
apt-get, and only while /collect's config carries the top-level `dnf` key
(E1: a server that reads rpm payloads sends it). Same endpoint, hash keys,
schedule and four messages as apt; every message names its manager
(`manager: "dnf"`, `dnf_version: 4|5`), an apt message names none.

Every dnf call is `dnf -C -q --setopt=skip_if_unavailable=True` under
LC_ALL=C and TZ=UTC: from the system cache only (-C), so one repository
without a cache never fails the read (probe 10), and every time dnf prints in
UTC. dnf5 answers in JSON; dnf 4 prints `repolist --all -v` text, the same on
4.7, 4.14 and 4.20 (tests/fixtures/dnf_state/).

The payload never carries a URL, a credential, a file name or a log line: a
repository is its id or a mark in its place, its scrubbed name (E13,
`repository_label`), its host and the sha256 of its canonical source
(`repository_key`, E16). Ages, never timestamps; the hash covers the absolute
times the ages are measured from (E31).

The contract is tests/fixtures/rpm_state_contract_payload.json.
"""

import codecs
import configparser
import fnmatch
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import tempfile
import time
from datetime import datetime, timezone
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit

from fivenines_agent import apt_state
from fivenines_agent.bounded import WorkerTimeout, call_bounded
from fivenines_agent.cli import VERSION
from fivenines_agent.debug import log
from fivenines_agent.logs import redact
from fivenines_agent.scrub import log_safe, scrub_str
from fivenines_agent.subprocess_utils import get_clean_env

MANAGER = "dnf"

# --- Bounds -------------------------------------------------------------------

COMMAND_TIMEOUT = 60
COMMAND_GRACE = 2
READ_BUDGET = 240
# Step 3 (package_events): its own budget, after step 1's read (R7).
EVENTS_BUDGET = 60

MAX_REPOSITORIES = 64
MAX_REPO_ERRORS = 64
MAX_EXCLUDED = 500
MAX_REBOOT_PKGS = 64
MAX_KERNELS = 8
FIELD_MAX = 256
NAME_MAX = 64
# A repository's configured name is sent only under this length (E13).
REPO_NAME_MAX = 128

# dnf's log, read from its end (E14).
LOG_READ_BYTES = 4 * 1024 * 1024
LOG_WINDOW = 48 * 3600
# A config file, a needs-restarting.d list, a versionlock list.
CONFIG_MAX_BYTES = 1024 * 1024
SMALL_FILE_MAX_BYTES = 256

# Repository checks (A1 for rpm): every 6 h, at most 64, 10 s each.
CHECK_INTERVAL = 6 * 3600
MAX_CHECKS = MAX_REPOSITORIES
CHECK_TIMEOUT = 10
CHECK_RUN_BUDGET = 600
CHECK_MIN_TIME = 1
CHECK_READ_BYTES = 64 * 1024
MAX_REDIRECTS = 3
FUTURE_DATE_TOLERANCE = 3600
MAX_ALTERNATES = 8

# The whole body (E30): the server ignores an inflated body over
# MAX_APT_STATE_BODY_BYTES (7,791,456); the agent keeps it under this,
# package_events aside (they keep their own 1,500,000).
BODY_BUDGET_BYTES = 6_000_000

# --- Host paths (through _path, so tests can root them elsewhere) -------------

OS_RELEASE = "/etc/os-release"
OS_RELEASE_FALLBACK = "/usr/lib/os-release"
DNF4_CONF = "/etc/dnf/dnf.conf"
# dnf 4's default reposdir; dnf5 adds its own.
DNF4_REPOSDIRS = ("/etc/yum.repos.d", "/etc/yum/repos.d", "/etc/distro.repos.d")
DNF5_REPOSDIR = "/usr/share/dnf5/repos.d"
# Where dnf 4 reads its variables without a varsdir= (libdnf's VARS_DIRS),
# in its order: a later directory's file overrides an earlier one's. dnf5
# names its own (varsdir).
DNF4_VARSDIRS = ("/etc/yum/vars", "/etc/dnf/vars")
# dnf5's main configuration drop-ins.
DNF5_CONF_DIRS = ("/etc/dnf/libdnf5.conf.d", "/usr/share/dnf5/libdnf.conf.d")
# What dnf5 5.4 dumps by default (measured on Fedora 45): the directories the
# first snapshot watches before dnf5 names its own.
DNF5_DEFAULT_MAIN = {
    "system_cachedir": "/var/cache/libdnf5",
    "reposdir": "/etc/yum.repos.d,/etc/distro.repos.d,/usr/share/dnf5/repos.d",
    "varsdir": "/usr/share/dnf5/vars.d,/etc/dnf/vars",
}
DNF4_LOG = "/var/log/dnf.log"
DNF5_LOG = "/var/log/dnf5.log"
DNF4_CACHE = "/var/cache/dnf"
DNF5_CACHE = "/var/cache/libdnf5"
RPMDB_PATHS = (
    "/var/lib/rpm/rpmdb.sqlite",
    "/var/lib/rpm/Packages",
    "/usr/lib/sysimage/rpm/rpmdb.sqlite",
)
NEEDS_RESTARTING_DIR = "/etc/dnf/plugins/needs-restarting.d"
VERSIONLOCK_LIST = "/etc/dnf/plugins/versionlock.list"
VERSIONLOCK_CONF = "/etc/dnf/plugins/versionlock.conf"
VERSIONLOCK_TOML = "/etc/dnf/versionlock.toml"
SUBMAN_PLUGIN_CONF = "/etc/dnf/plugins/subscription-manager.conf"
CONSUMER_CERT = "/etc/pki/consumer/cert.pem"
SUBSCRIPTION_MANAGER = "/usr/sbin/subscription-manager"
PROC_UPTIME = "/proc/uptime"
PROC_STAT = "/proc/stat"
PROC_1 = "/proc/1"
MODULES_DIR = "/lib/modules"
SYSTEM_CA_BUNDLES = (
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/certs/ca-certificates.crt",
)

# The Red Hat family by /etc/os-release ID / ID_LIKE.
RPM_FAMILY = ("rhel", "fedora", "centos", "amzn")
# Releases whose package manager is yum 3 (premise 6, YUM.0-YUM.2 later):
# Amazon Linux 2, and the EL family (by ID or ID_LIKE: Oracle Linux names
# only fedora in ID_LIKE) before 8.
YUM_AMZN = ("2",)
EL_FAMILY = ("rhel", "centos", "ol", "scientific")
YUM_EL_MAJOR_BEFORE = 8

# needs-restarting's core packages (dnf-plugins-core, probe 11).
CORE_PACKAGES = (
    "kernel",
    "kernel-rt",
    "glibc",
    "linux-firmware",
    "systemd",
    "dbus",
    "dbus-broker",
    "dbus-daemon",
    "microcode_ctl",
)

# MirrorManager hosts: their query names the repository (E3, E16).
MIRRORMANAGER_HOSTS = (
    "mirrors.fedoraproject.org",
    "mirrors.centos.org",
    "mirrors.rockylinux.org",
)
MIRRORMANAGER_SELECTOR = ("arch", "repo")


def _path(path):
    """A host path, under apt_state's _ROOT (tests point it at a temporary
    tree): one root for both readers, whose helpers (tz, container) this
    reader shares."""
    return apt_state._path(path)


# A payload key left out (subscription off RHEL), never sent as null.
_ABSENT = object()


class DnfStateError(Exception):
    """A read that cannot be trusted: {status: error, reason, manager}."""

    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


class DnfUnavailable(Exception):
    """A dnf the reader cannot read: {status: unavailable, manager}."""


def _now():
    return time.time()


def _age(when, now):
    return max(0, int(now - when))


def _scrub(value, max_len=FIELD_MAX):
    if value is None:
        return None
    value = scrub_str(value, max_len)
    return value if value else None


def _read_file(path, limit):
    """A regular file whole, None when it cannot be read or is over limit:
    a configuration read in part would read as complete (an option past the
    cut taken for absent)."""
    data = apt_state._read_file(path, limit + 1)
    if data is None or len(data) > limit:
        return None
    return data


def _absent(path):
    """True only when nothing is at path (ENOENT): a path the agent cannot
    look at (EACCES on a directory above it) is not an absent one."""
    try:
        os.lstat(path)
    except FileNotFoundError:
        return True
    except OSError:
        return False
    return False


def _iso(epoch):
    """An epoch as ISO 8601 UTC, None for a missing or absurd one."""
    if epoch is None or epoch <= 0:
        return None
    try:
        parsed = datetime.fromtimestamp(epoch, tz=timezone.utc)
    except (OverflowError, OSError, ValueError):
        return None
    return parsed.strftime("%Y-%m-%dT%H:%M:%SZ")


# --- The system ---------------------------------------------------------------


def _os_release_value(raw):
    raw = raw.strip()
    if len(raw) >= 2 and raw[0] == raw[-1] and raw[0] in "\"'":
        raw = raw[1:-1]
    return raw


def read_os_release():
    """{ID, ID_LIKE, VERSION_ID} of /etc/os-release (else /usr/lib's), {}
    when neither exists, None when one exists but neither can be read (an
    unknown system, never one outside the family)."""
    unreadable = False
    for path in (OS_RELEASE, OS_RELEASE_FALLBACK):
        data = _read_file(_path(path), CONFIG_MAX_BYTES)
        if data is None:
            unreadable = unreadable or not _absent(_path(path))
            continue
        values = {}
        for line in data.decode("utf-8", "replace").splitlines():
            name, sep, raw = line.partition("=")
            if sep and name.strip() in ("ID", "ID_LIKE", "VERSION_ID"):
                values[name.strip()] = _os_release_value(raw)
        return values
    return None if unreadable else {}


def rpm_family(osr):
    words = [osr.get("ID", "")] + osr.get("ID_LIKE", "").split()
    return any(word.lower() in RPM_FAMILY for word in words)


def _major(version_id):
    match = re.match(r"(\d+)", version_id or "")
    return int(match.group(1)) if match else None


def yum_release(osr):
    """True on a release whose manager is yum 3 (Amazon Linux 2, EL 7 and
    earlier), whatever else is installed (EPEL's dnf 0.6 included): no dnf
    reading there."""
    words = [osr.get("ID", "")] + osr.get("ID_LIKE", "").split()
    words = [w.lower() for w in words]
    version = osr.get("VERSION_ID", "")
    if osr.get("ID", "").lower() == "amzn":
        return version in YUM_AMZN
    if "fedora" == osr.get("ID", "").lower():
        return False
    major = _major(version)
    if any(w in EL_FAMILY for w in words) and major is not None:
        return major < YUM_EL_MAJOR_BEFORE
    return False


def _which(name):
    """The command's path on the clean PATH, None when it is not there."""
    return shutil.which(name, path=get_clean_env().get("PATH"))


def _dnf_version(path):
    """The dnf the `dnf` command is: 5 when it resolves to dnf5 (Fedora 41+
    links /usr/bin/dnf to dnf5), else 4. An optional dnf5 installed beside
    dnf 4 (Fedora 40, an EL host) is not the system's dnf: its cache and log
    are not the ones dnf keeps."""
    return 5 if os.path.basename(os.path.realpath(path)).startswith("dnf5") else 4


def _euid():
    geteuid = getattr(os, "geteuid", None)
    return geteuid() if geteuid is not None else None


_UNREAD = object()


def detect(osr=_UNREAD):
    """What this host's package manager is, for the dnf reader:
    ("dnf", 5) or ("dnf", 4) to read; ("yum", None) or ("dnf", None) for an
    rpm system dnf cannot read (an `unavailable` naming it); None for a host
    outside the Red Hat family (an `unavailable` naming none); ("error",
    version) when the os-release file cannot be read: an error, never an
    `unavailable`, which clears what the server stored. osr: the
    os-release read_os_release gave (read here when not given)."""
    if osr is _UNREAD:
        osr = read_os_release()
    if osr is None:
        dnf = _which("dnf")
        if dnf:
            return ("error", _dnf_version(dnf))
        return ("error", 5 if _which("dnf5") else None)
    if not rpm_family(osr):
        return None
    if yum_release(osr):
        # A yum system, never read as dnf.
        return ("yum", None)
    if _euid() == 0:
        # dnf run as root takes dnf's own lock and writes its cache and log
        # (it could stall the administrator's transactions): never read.
        return ("dnf", None)
    dnf = _which("dnf")
    if dnf:
        return ("dnf", _dnf_version(dnf))
    if _which("dnf5"):
        return ("dnf", 5)
    if _which("yum"):
        return ("yum", None)
    return ("dnf", None)


def dnf_requested(config):
    """True when the server reads rpm payloads (top-level `dnf` key, E1)."""
    return isinstance(config, dict) and bool(config.get("dnf"))


# What package_state asks every reader of READERS.
requested = dnf_requested


def events_requested(config):
    """True when the server reads step 3's `package_events` (top-level
    `dnf_events` key, G2): the history is read only then."""
    return isinstance(config, dict) and bool(config.get("dnf_events"))


def pending_requested(config):
    """True when the server reads step 2's sections (top-level `dnf_pending`
    key, G1): `upgrade` and `policy` are read only then."""
    return isinstance(config, dict) and bool(config.get("dnf_pending"))


# --- Commands -----------------------------------------------------------------

# A command abandoned at its deadline and still running: step 1's, and step
# 2's and step 3's apart, so a stalled step 2 or step 3 command never holds
# back the step 1 read.
_stalled_command = None
_stalled_pending = None
_stalled_events = None


class _Reader:
    """apt_state._Reader's twin: one deadline for the read, each command on a
    bounded worker, LC_ALL=C (the clean env) and TZ=UTC (dnf 4 and systemctl
    print times in the process's zone). `home`: a private directory for the
    user state and cache dnf5 creates (XDG_STATE_HOME, XDG_CACHE_HOME), since
    the agent's own home is root's (/opt/fivenines): dnf5 fails every command
    when it cannot create ~/.local/state (measured on dnf5 5.4)."""

    def __init__(self, budget=READ_BUDGET, home=None):
        self.deadline = time.monotonic() + budget
        self.home = home

    def run(self, argv, pending=False, events=False):
        """(exit status, stdout, stderr). pending: a step 2 command, events:
        a step 3 one, each single flight on its own slot."""
        global _stalled_command, _stalled_pending, _stalled_events
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            raise DnfStateError("timeout")
        if events:
            stalled = _stalled_events
        else:
            stalled = _stalled_pending if pending else _stalled_command
        if stalled is not None and stalled.is_alive():
            raise DnfStateError("timeout")
        if events:
            _stalled_events = None
        elif pending:
            _stalled_pending = None
        else:
            _stalled_command = None
        timeout = min(COMMAND_TIMEOUT, remaining)
        env = get_clean_env()
        env["TZ"] = "UTC"
        if self.home is not None:
            env["XDG_STATE_HOME"] = os.path.join(self.home, "state")
            env["XDG_CACHE_HOME"] = os.path.join(self.home, "cache")
        try:
            result = call_bounded(
                lambda: subprocess.run(
                    argv, capture_output=True, timeout=timeout, env=env
                ),
                timeout + COMMAND_GRACE,
                name="dnf-state-command",
            )
        except WorkerTimeout as e:
            if events:
                _stalled_events = e.worker
            elif pending:
                _stalled_pending = e.worker
            else:
                _stalled_command = e.worker
            raise DnfStateError("timeout")
        except subprocess.TimeoutExpired:
            raise DnfStateError("timeout")
        except OSError:
            raise DnfStateError("command_failed")
        return (
            result.returncode,
            result.stdout.decode("utf-8", "replace"),
            result.stderr.decode("utf-8", "replace"),
        )

    def optional(self, argv):
        """run(), None for a command that could not start or exited
        non-zero (a section's own null, never the read's error). A timeout
        still ends the read: the read's budget is spent."""
        try:
            rc, stdout, _stderr = self.run(argv)
        except DnfStateError as e:
            if e.reason == "timeout":
                raise
            return None
        return stdout if rc == 0 else None


def _dnf(version, *args):
    binary = "dnf5" if version == 5 else "dnf"
    return [binary, "-C", "-q", "--setopt=skip_if_unavailable=True", *args]


# rpm's query formats. `%|EPOCH?{%{EPOCH}:}:{}|` prints `<epoch>:` only for a
# package that has one: rpm's own [epoch:]version-release.
EVR_QF = "%|EPOCH?{%{EPOCH}:}:{}|%{VERSION}-%{RELEASE}"
RPM_QA_QF = "%{NAME}|%{ARCH}|" + EVR_QF + "|%{INSTALLTIME}\\n"
OWNER_QF = "%{NAME}|%{ARCH}|" + EVR_QF + "\\n"
NAME_QF = "%{NAME}\\n"
RELEASE_QF = "%{NAME}|%{VERSION}\\n"
RELEASEVER_PROVIDE = "system-release(releasever)"


def _systemctl(*args):
    return ["systemctl", "show", *args]


def _timer_argv(unit):
    return _systemctl(f"{unit}.timer", "-p", "UnitFileState", "-p", "LastTriggerUSec")


def _service_argv(unit):
    return _systemctl(
        f"{unit}.service",
        "-p",
        "Result",
        "-p",
        "ExecMainStatus",
        "-p",
        "ExecMainExitTimestamp",
    )


# The metadata timer's units, in the order asked: dnf5 ships its own
# (dnf5-makecache), and may keep the dnf 4 name.
MAKECACHE_UNITS = {4: ("dnf-makecache",), 5: ("dnf5-makecache", "dnf-makecache")}
TIMER_ARGV = _timer_argv("dnf-makecache")
SERVICE_ARGV = _service_argv("dnf-makecache")
BOOT_ARGV = _systemctl("-p", "UnitsLoadStartTimestamp")


# --- Times --------------------------------------------------------------------

_MONTHS = {
    m: i
    for i, m in enumerate(
        ("Jan", "Feb", "Mar", "Apr", "May", "Jun")
        + ("Jul", "Aug", "Sep", "Oct", "Nov", "Dec"),
        start=1,
    )
}
# time.ctime() under TZ=UTC: dnf 4's Repo-updated and Repo-expire (last: ...).
_CTIME = re.compile(
    r"^[A-Z][a-z]{2} ([A-Z][a-z]{2}) +(\d{1,2}) (\d\d):(\d\d):(\d\d) (\d{4})$"
)
# systemctl show's timestamps under TZ=UTC.
_SYSTEMD_TIME = re.compile(
    r"^[A-Z][a-z]{2} (\d{4})-(\d\d)-(\d\d) (\d\d):(\d\d):(\d\d) UTC$"
)
# dnf.log and dnf5.log: ISO 8601 with the zone offset.
_LOG_TIME = re.compile(r"^(\d{4})-(\d\d)-(\d\d)T(\d\d):(\d\d):(\d\d)([+-])(\d\d)(\d\d)")


def _epoch_of(year, month, day, hour, minute, second, offset=0):
    try:
        parsed = datetime(year, month, day, hour, minute, second, tzinfo=timezone.utc)
    except ValueError:
        return None
    return int(parsed.timestamp()) - offset


def parse_ctime(text):
    """dnf 4's time.ctime() (TZ=UTC) as an epoch, None if unreadable."""
    match = _CTIME.match((text or "").strip())
    if not match or match.group(1) not in _MONTHS:
        return None
    month = _MONTHS[match.group(1)]
    day, hour, minute, second, year = (int(g) for g in match.group(2, 3, 4, 5, 6))
    return _epoch_of(year, month, day, hour, minute, second)


def parse_systemd_time(text):
    match = _SYSTEMD_TIME.match((text or "").strip())
    if not match:
        return None
    return _epoch_of(*(int(g) for g in match.groups()))


def parse_log_time(line):
    match = _LOG_TIME.match(line)
    if not match:
        return None
    year, month, day, hour, minute, second = (int(g) for g in match.groups()[:6])
    offset = (int(match.group(8)) * 60 + int(match.group(9))) * 60
    if match.group(7) == "-":
        offset = -offset
    return _epoch_of(year, month, day, hour, minute, second, offset)


# --- The repository key (E16) and name (E13) ----------------------------------

_DEFAULT_PORTS = {"http": 80, "https": 443, "ftp": 21}


def _split(url):
    """urlsplit, None for a URL it refuses (a bracketed host that is no IP
    address): a configured or cached URL is never trusted to parse."""
    try:
        return urlsplit((url or "").strip())
    except ValueError:
        return None


def canonical_source(url):
    """A source as the key covers it: scheme, userinfo and fragment dropped,
    the host lowercased, a non-default port kept, the trailing slash
    stripped, the query dropped except a MirrorManager host's `repo` and
    `arch` (sorted), which name the repository there. A URL urlsplit
    refuses is kept as written."""
    split = _split(url)
    if split is None:
        return (url or "").strip()
    host = (split.hostname or "").lower()
    if ":" in host:
        host = f"[{host}]"
    try:
        port = split.port
    except ValueError:
        port = None
    netloc = host
    if port is not None and port != _DEFAULT_PORTS.get(split.scheme.lower()):
        netloc = f"{host}:{port}"
    query = ""
    if (split.hostname or "").lower() in MIRRORMANAGER_HOSTS:
        pairs = sorted(
            (k, v)
            for k, v in parse_qsl(split.query, keep_blank_values=True)
            if k in MIRRORMANAGER_SELECTOR
        )
        query = urlencode(pairs)
    return netloc + split.path.rstrip("/") + ("?" + query if query else "")


def repository_key(repo_id, source):
    """sha256 of `dnf`, the repository's id and its canonical source, joined
    by a NUL: 64 lowercase hex characters (E16)."""
    material = "\0".join((MANAGER, repo_id, canonical_source(source)))
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def repository_host(source):
    split = _split(source)
    return apt_state.host_label(split) if split is not None else None


def repository_scheme(source):
    split = _split(source)
    return apt_state.scheme_label(split.scheme) if split is not None else None


_NAME_UNSAFE = re.compile(r"://|@|\?|\w\s*=")


# The identifiers sent as they are, word for word: those the server compares
# with a reference, then those their vendors publish in a .repo file. The server
# keeps the same ones (tests/fixtures/dnf_state/repository_labels.json, its copy).
PUBLISHED_IDS = frozenset(
    "amazonlinux amzn2-core appstream baseos crb epel extras extras-common fedora"
    " powertools updates"
    " docker-ce-stable docker-ce-stable-source docker-ce-test docker-ce-test-source"
    " hashicorp hashicorp-test tailscale-stable nvidia-container-toolkit"
    " nvidia-container-toolkit-experimental gh-cli packages-microsoft-com-prod"
    " packages-microsoft-com-mssql-server-2022 vscode-yum jenkins"
    " cuda-rhel9-x86_64 crowdsec_crowdsec".split()
)
# Oracle's repositories of one update, which the server knows to be frozen on it.
_ORACLE_ID = re.compile(
    r"ol(?:[7-9]|10)_u(?:\d|10)_"
    r"(?:(?:baseos_)?base|security_validation|developer(?:_EPEL)?)",
    re.ASCII,
)
# A COPR project's, `copr:<server>:<owner>:<project>` (a directory may follow), and
# one it depends on. No tool leaves a ":" of an address in an id.
_COPR_ID = re.compile(r"copr(?:dep)?:[\w.-]+(?::[\w.+-]+){2,}", re.ASCII)
# A name a tool made of an address (dnf's and yum's config-manager begin it so, dnf5
# ends it so), or one that holds the start of an address: "file:/", a port and its "/".
_MADE_BY_A_TOOL = re.compile(
    r"\A(?:created by (?:dnf|yum) config-manager from |added from: )"
    r"| - Created by dnf5 config-manager\Z|:/|:[0-9]+/"
)


def _known_id(repo_id):
    """Whether an id is sent as it is. Nothing in an id tells one a tool made from one
    somebody chose, so it is never judged on its look."""
    return (
        repo_id in PUBLISHED_IDS
        or _ORACLE_ID.fullmatch(repo_id) is not None
        or _COPR_ID.fullmatch(repo_id) is not None
    )


def repository_label(repo):
    """(id, name) of a repository's row. An id that is not known is a mark, the
    first eight characters of the row's key. A name that holds such an id, or that a
    tool made, is the host, or the scheme without one."""
    name, known = repo.name or "", _known_id(repo.id)
    if _MADE_BY_A_TOOL.search(name) or (not known and repo.id in name):
        name = ""
    if known:
        return _scrub(repo.id), repository_name(name, repo.id)
    mark = f"({repository_key(repo.id, repo.source or '')[:8]})"
    where = repository_host(repo.source) or repository_scheme(repo.source)
    return mark, repository_name(name, where or mark)


def repository_name(name, repo_id):
    """The configured name when it holds no URL, `@`, query or `key=value`,
    nothing the log redaction would change (a bearer token, a long blob) and
    is under REPO_NAME_MAX characters; else the id (E13)."""
    if (
        name
        and len(name) < REPO_NAME_MAX
        and not _NAME_UNSAFE.search(name)
        and redact(name) == name
    ):
        return _scrub(name)
    return _scrub(repo_id)


# --- dnf's configuration ------------------------------------------------------


def _ini(path):
    """A dnf ini file as {section: {key: value}}, None when it cannot be read
    or parsed. Besides a configparser.Error, Python 3.10-3.12's parser raises
    AttributeError on an option with no value followed by an indented
    continuation line (#451), which ended the whole read: unparseable too."""
    data = _read_file(_path(path), CONFIG_MAX_BYTES)
    if data is None:
        return None
    parser = configparser.RawConfigParser(
        strict=False,
        allow_no_value=True,
        interpolation=None,
        default_section="\0",
    )
    try:
        parser.read_string(data.decode("utf-8", "replace"))
    except (configparser.Error, AttributeError):
        return None
    return {
        section: {k: (v or "") for k, v in parser.items(section)}
        for section in parser.sections()
    }


def _ini_or_none(path):
    """_ini for the yum reader, which also reads a file _ini itself raises
    on (anything but its parse) as unreadable."""
    try:
        return _ini(path)
    except Exception:
        return None


def _patterns(value):
    return [p for p in re.split(r"[\s,]+", value or "") if p]


def _flag(value, default):
    if value is None:
        return default
    value = value.strip().lower()
    if value in ("1", "yes", "true", "on"):
        return True
    if value in ("0", "no", "false", "off"):
        return False
    return default


def _int(value):
    try:
        return int((value or "").strip())
    except ValueError:
        return None


_DUMP_HEADER = re.compile(r'^=+ (?:"(.*)" repository|Main) configuration: =+$')
_DUMP_VARIABLES = re.compile(r"^=+ Variables: =+$")


def parse_dump(text):
    """dnf5's --dump-main-config / --dump-repo-config / --dump-variables:
    {section: {key: value}}, the main section and the variables under "",
    a repository under its id. A key printed with no ` = ` has no value."""
    sections = {}
    current = None
    for line in text.splitlines():
        header = _DUMP_HEADER.match(line)
        if header:
            current = sections.setdefault(header.group(1) or "", {})
            continue
        if _DUMP_VARIABLES.match(line):
            current = sections.setdefault("", {})
            continue
        if current is None or not line.strip():
            continue
        key, sep, value = line.partition(" = ")
        if not sep:
            key, value = line.rstrip(" ="), ""
        current[key.strip()] = value.strip()
    return sections


class _Config:
    """What the read needs of dnf's configuration, per dnf version: the main
    options, each repository's own (by id), the variables."""

    def __init__(self, main, repos, variables, readable):
        self.main = main
        self.repos = repos
        self.variables = variables
        # False when the main configuration could not be read: the excludes
        # are then unknown (null), and so is every proxy (no check).
        self.readable = readable

    def known(self, repo_id):
        """True when the repository's own options were read (its section of
        the file dnf 4 read it from, or dnf5's repo dump): else its proxy,
        certificate and excludes are unknown, never guessed."""
        return self.readable and repo_id in self.repos

    def repo(self, repo_id):
        return self.repos.get(repo_id, {})

    def cache_dir(self, version):
        if version == 5:
            return self.main.get("system_cachedir") or DNF5_CACHE
        return _dnf4_cache_dir(self.main)


def _dnf4_cache_dir(main):
    """The cache dnf 4 reads under -C: -C points cachedir at the system cache
    before dnf.conf is read, so dnf.conf's cachedir= wins (#408); its
    system_cachedir= comes too late to matter. None, never the default, for
    a relative cachedir= or one holding a variable, which dnf substitutes (a
    yum-era /var/cache/yum/$basearch/$releasever): the listing names the
    directory then (_listed_cache_dir, #425)."""
    cache = main.get("cachedir")
    if cache is None:
        return DNF4_CACHE
    if not cache.startswith("/") or "$" in cache:
        return None
    return cache


# What dnf 4's first read of a variable file decodes: TextIOWrapper decodes
# its whole first chunk before readline() returns the line.
VARIABLE_CHUNK_BYTES = 8192


def _read_variable(path):
    """A variable file as dnf 4's update_from_etc reads it: its first line in
    text mode (CR LF and a lone CR end a line as LF does), without its end,
    an empty one included, whatever follows it (#408). None, the file
    skipped as dnf skips it, when it cannot be read or when dnf's readline
    would raise: TextIOWrapper decodes its first VARIABLE_CHUNK_BYTES whole,
    a sequence the chunk cuts held for the next read, and holds back a CR
    ending the decoded text (a LF may follow), so a file that ends before
    the line does is decoded to its end (an incomplete sequence there
    raises). None too when that first line runs past SMALL_FILE_MAX_BYTES or
    past the chunk (what dnf reads is not known)."""
    data = apt_state._read_file(path, VARIABLE_CHUNK_BYTES)
    if data is None:
        return None
    decoder = codecs.getincrementaldecoder("utf-8")()
    try:
        text = decoder.decode(data, final=False)
        held_cr = text.endswith("\r")
        if held_cr:
            text = text[:-1]
        ends = [i for i in (text.find("\r"), text.find("\n")) if i >= 0]
        if not ends:
            if len(data) >= VARIABLE_CHUNK_BYTES:
                return None
            # The next read is the end of the file: what was held is
            # decoded, or raises.
            text += decoder.decode(b"", final=True) + ("\r" if held_cr else "")
            ends = [i for i in (text.find("\r"),) if i >= 0]
    except UnicodeDecodeError:
        return None
    if ends:
        text = text[: min(ends)]
    if len(text.encode("utf-8")) > SMALL_FILE_MAX_BYTES:
        return None
    return text


def _config_dnf4(repo_files):
    """dnf 4: /etc/dnf/dnf.conf's [main] and each listed repository's own
    section of the file dnf read it from (the listing's Repo-filename: the
    first file in name order wins a duplicate id, as dnf's RepoDict)."""
    conf = _ini(DNF4_CONF)
    main = (conf or {}).get("main", {})
    repos = {}
    files = {}
    for repo_id, path in repo_files.items():
        if not path:
            continue
        if path not in files:
            files[path] = _ini(path)
        sections = files[path]
        if sections is not None and repo_id in sections:
            repos[repo_id] = sections[repo_id]
    variables = {}
    for directory in _varsdirs(main):
        for name in ("releasever", "basearch"):
            # A later directory's overrides an earlier one's (#408).
            value = _read_variable(_path(f"{directory}/{name}"))
            if value is not None:
                variables[name] = value
    return _Config(main, repos, variables, conf is not None)


def _main_dnf5(reader):
    """dnf5's resolved main configuration. Required: a dump that fails is dnf
    itself failing (dnf_failed); one naming no absolute system cache is a
    dnf5 never probed, read as one dnf cannot read (never a guessed path)."""
    rc, main_text, _stderr = reader.run(_dnf(5, "--dump-main-config"))
    if rc != 0:
        raise DnfStateError("dnf_failed")
    main = parse_dump(main_text).get("", {})
    if not main.get("system_cachedir", "").startswith("/"):
        raise DnfUnavailable()
    return main


def _config_dnf5(reader, main):
    """dnf5's resolved configuration: its main one, each repository's, the
    variables."""
    repos_text = reader.optional(_dnf(5, "--dump-repo-config=*"))
    vars_text = reader.optional(_dnf(5, "--dump-variables"))
    repos = parse_dump(repos_text or "")
    repos.pop("", None)
    variables = parse_dump(vars_text or "").get("", {})
    return _Config(main, repos, variables, True)


# --- The repository listing ---------------------------------------------------

_DNF4_FIELD = re.compile(r"^(Repo-[A-Za-z-]+)\s*:\s?(.*)$")
_DNF4_EXPIRE = re.compile(r"^(-?\d+ second\(s\)|Never|Instant) \(last: (.*)\)$")
_DNF4_MORE = re.compile(r"^(\S+) \(\d+ more\)$")
# stderr lines dnf 4 writes on a cache-only listing (4.7, 4.14, 4.20 alike).
_DNF4_NO_CACHE = re.compile(r"^Error: Cache-only enabled but no cache for '(.+)'$")
_DNF4_IGNORING = re.compile(r"^Ignoring repositories: (.+)$")
# What dnf 4's repolist logs (a warning, on stderr) when it has no
# repository at all: the only empty listing it prints (dnf/cli/commands/
# repolist.py).
_DNF4_EMPTY = re.compile(r"^No repositories available$")
_DNF4_KNOWN = (
    _DNF4_EMPTY,
    re.compile(r"^Repository .+ is listed more than once in the configuration$"),
    # A .repo section without name= (measured on dnf 4.7 and 4.14): dnf
    # names it after its id, and lists it.
    re.compile(r"^Repository .+ is missing name in configuration, using id\.$"),
    re.compile(r"^Last metadata expiration check: "),
    re.compile(r"^Not root, Subscription Management repositories not updated$"),
    re.compile(r"^This system is (?:not )?registered\b"),
    re.compile(r"^Loaded plugins: "),
)


def parse_dnf4_listing(text):
    """`repolist --all -v`'s repository blocks, in order: [{field: value}]
    (the first value of a field kept). The header lines before the first
    block (DNF version, cachedir, plugins' notes) are not fields; a `Repo-`
    field there is parse_failed."""
    blocks = []
    current = None
    last = None
    for line in text.splitlines():
        match = _DNF4_FIELD.match(line)
        if match:
            name, value = match.group(1), match.group(2).strip()
            if name == "Repo-id":
                current = {}
                blocks.append(current)
            elif current is None:
                # A field before any Repo-id: a listing shape never seen.
                raise DnfStateError("parse_failed")
            if current is not None and name not in current:
                current[name] = value
                last = name
            else:
                last = None
            continue
        stripped = line.strip()
        if current is None or not stripped or stripped.startswith("Updated"):
            continue
        if line[:1].isspace() and last is not None:
            # A value wrapped onto the next line (fmtKeyValFill).
            current[last] = f"{current[last]} {stripped}"
    return blocks


def parse_dnf4_stderr(text):
    """(ids dnf named skipped, an unknown line seen)."""
    skipped = set()
    unknown = False
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        match = _DNF4_NO_CACHE.match(line)
        if match:
            skipped.add(match.group(1))
            continue
        match = _DNF4_IGNORING.match(line)
        if match:
            skipped.update(i.strip() for i in match.group(1).split(",") if i.strip())
            continue
        if any(p.match(line) for p in _DNF4_KNOWN):
            continue
        unknown = True
    return skipped, unknown


def _dnf4_urls(block):
    """(metalink, mirrorlist, [baseurl]) of a dnf 4 block. A Repo-baseurl
    of `<mirror> (N more)` is the first mirror dnf picked, not a configured
    base URL."""
    metalink = block.get("Repo-metalink") or None
    mirrorlist = block.get("Repo-mirrors") or None
    raw = block.get("Repo-baseurl") or ""
    baseurls = []
    if raw and not _DNF4_MORE.match(raw):
        baseurls = [u.strip() for u in raw.split(", ") if u.strip()]
    return metalink, mirrorlist, baseurls


def _dnf4_expire(raw):
    """(metadata_expire seconds, last confirmation epoch) of Repo-expire."""
    match = _DNF4_EXPIRE.match((raw or "").strip())
    if not match:
        return None, None
    word = match.group(1)
    if word == "Never":
        expire = -1
    elif word == "Instant":
        expire = 0
    else:
        expire = int(word.split()[0])
    return expire, parse_ctime(match.group(2))


class _Repo:
    """One enabled repository as the read saw it."""

    def __init__(self, repo_id, name):
        self.id = repo_id
        self.name = name
        self.metalink = None
        self.mirrorlist = None
        self.baseurls = []
        self.file = None
        self.date = None
        self.confirmed = None
        self.expire = None
        self.has_metadata = False
        self.loaded = False
        self.excludes = []
        self.includes = []

    @property
    def url_kind(self):
        if self.metalink:
            return "metalink"
        if self.mirrorlist:
            return "mirrorlist"
        if self.baseurls:
            return "baseurl"
        return None

    @property
    def source(self):
        return self.metalink or self.mirrorlist or (self.baseurls or [None])[0]


def _listed_cache_dir(text):
    """The cache directory dnf 4 prints above the first repository of its
    verbose listing, its variables substituted; None when it prints none."""
    for line in text.splitlines():
        if _DNF4_FIELD.match(line):
            break
        if line.startswith("cachedir: "):
            return line.partition(" ")[2].strip()
    return None


def read_dnf4_listing(reader):
    """(the repositories, an unknown stderr line seen, the cache directory
    the listing names)."""
    rc, stdout, stderr = reader.run(_dnf(4, "repolist", "--all", "-v"))
    if rc != 0:
        raise DnfStateError("dnf_failed")
    blocks = parse_dnf4_listing(stdout)
    skipped, unknown = parse_dnf4_stderr(stderr)
    if not blocks and not any(
        _DNF4_EMPTY.match(line.strip()) for line in stderr.splitlines()
    ):
        # No repository block, and dnf did not say it has none: a listing
        # the agent cannot read, never an empty inventory.
        raise DnfStateError("parse_failed")
    repos = []
    seen = set()
    for block in blocks:
        repo_id = block.get("Repo-id")
        if not repo_id:
            raise DnfStateError("parse_failed")
        if repo_id in seen:
            continue
        status = block.get("Repo-status")
        if status not in ("enabled", "disabled"):
            raise DnfStateError("parse_failed")
        # A repository dnf skipped is listed `disabled`; stderr names it.
        if status != "enabled" and repo_id not in skipped:
            continue
        seen.add(repo_id)
        repo = _Repo(repo_id, block.get("Repo-name"))
        repo.metalink, repo.mirrorlist, repo.baseurls = _dnf4_urls(block)
        repo.file = block.get("Repo-filename") or None
        repo.date = parse_ctime(block.get("Repo-updated"))
        repo.expire, repo.confirmed = _dnf4_expire(block.get("Repo-expire"))
        repo.has_metadata = status == "enabled" and repo.date is not None
        repo.loaded = repo.has_metadata and repo_id not in skipped and not unknown
        repos.append(repo)
    listed = {block.get("Repo-id") for block in blocks}
    if skipped - listed:
        # dnf named a repository it skipped that the listing does not show:
        # a listing the agent cannot read, never a shorter inventory.
        raise DnfStateError("parse_failed")
    return repos, unknown, _listed_cache_dir(stdout)


# dnf5's help for the listing: it lists --json where `repo info` takes it
# (5.4.6.0 prints `  --json  Request json output format`; probed on Fedora 45).
DNF5_HELP_ARGS = ("repo", "info", "--help")

# The last dnf5 binary asked (path and stat) and whether its listing takes
# --json: one help run per binary per process.
_json_support = None


def _binary_identity(name):
    """(path, dev, inode, size, mtime_ns) of the binary name runs, or None."""
    path = shutil.which(name, path=get_clean_env().get("PATH"))
    if path is None:
        return None
    try:
        st = os.stat(path)
    except OSError:
        return None
    return (path, st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns)


def dnf5_lists_json(reader):
    """True when this dnf5's `repo info --help` lists --json, the only
    listing the reader reads (no text parser). Cached per binary: an
    upgraded dnf5 is asked again."""
    global _json_support
    identity = _binary_identity("dnf5")
    if identity is not None and _json_support is not None:
        cached_identity, supported = _json_support
        if cached_identity == identity:
            return supported
    rc, stdout, _stderr = reader.run(_dnf(5, *DNF5_HELP_ARGS))
    if rc != 0:
        raise DnfStateError("dnf_failed")
    supported = any(line.split()[:1] == ["--json"] for line in stdout.splitlines())
    if identity is not None:
        _json_support = (identity, supported)
    return supported


def dnf5_listing_argv(cache_dir):
    """dnf5's listing, its cache directory pinned to the system's: under -C a
    non-root dnf5 otherwise copies the system cache into its user cache (94
    MB on Fedora 45) and reports the copy's time as each repository's
    `timestamp`, its last confirmation (measured: same rows, no copy, the
    system cache's own times)."""
    return _dnf(5, f"--setopt=cachedir={cache_dir}", "repo", "info", "--json")


def read_dnf5_listing(reader, cache_dir=DNF5_CACHE):
    rc, stdout, stderr = reader.run(dnf5_listing_argv(cache_dir))
    if rc != 0:
        raise DnfStateError("dnf_failed")
    try:
        rows = json.loads(stdout)
    except ValueError:
        raise DnfStateError("parse_failed")
    if not isinstance(rows, list):
        raise DnfStateError("parse_failed")
    # dnf5 writes nothing on stderr for a skipped repository (its timestamp
    # reads -1): any line there is one the agent does not know (E20).
    unknown = bool(stderr.strip())
    repos = []
    seen = set()
    for row in rows:
        if not isinstance(row, dict) or not isinstance(row.get("id"), str):
            raise DnfStateError("parse_failed")
        if row["id"] in seen or row.get("is_enabled") is False:
            continue
        seen.add(row["id"])
        repo = _Repo(
            row["id"], row.get("name") if isinstance(row.get("name"), str) else None
        )
        repo.metalink = _str(row.get("metalink"))
        repo.mirrorlist = _str(row.get("mirrorlist"))
        base = row.get("base_url")
        repo.baseurls = (
            [u for u in base if isinstance(u, str) and u]
            if isinstance(base, list)
            else []
        )
        repo.file = _str(row.get("repo_file_path"))
        newest = _number(row.get("max_timestamp"))
        confirmed = _number(row.get("timestamp"))
        repo.date = newest if newest and newest > 0 else None
        repo.confirmed = confirmed if confirmed and confirmed > 0 else None
        repo.expire = _number(row.get("metadata_expire"))
        repo.has_metadata = repo.confirmed is not None
        repo.loaded = repo.has_metadata and not unknown
        excludes = row.get("exclude_pkgs")
        if isinstance(excludes, list):
            repo.excludes = [p for p in excludes if isinstance(p, str) and p]
        includes = row.get("include_pkgs")
        if includes is not None:
            # Any include list, or one of another shape: step 2 reads its
            # exclusions as unknown (_includes_set).
            repo.includes = (
                [p for p in includes if isinstance(p, str) and p]
                if isinstance(includes, list)
                else [""]
            )
        repos.append(repo)
    return repos, unknown


def _str(value):
    return value if isinstance(value, str) and value else None


def _number(value):
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value


# --- rpm ----------------------------------------------------------------------


def parse_rpm_qa(text):
    """[(name, arch, evr, installtime)] of RPM_QA_QF's lines; None when a
    line does not read (an rpm that printed something else)."""
    rows = []
    for line in text.splitlines():
        if not line:
            continue
        parts = line.split("|")
        if len(parts) != 4 or not parts[0] or not parts[3].isdigit():
            return None
        rows.append((parts[0], parts[1], parts[2], int(parts[3])))
    return rows


def _owner(reader, path):
    """The package owning path: (name, arch, evr), None for no owner."""
    stdout = reader.optional(["rpm", "-qf", "--qf", OWNER_QF, path])
    for line in (stdout or "").splitlines():
        parts = line.split("|")
        if len(parts) == 3 and all(parts):
            return tuple(parts)
    return None


def _release_packages(reader, paths):
    """The package owning each .repo file, by path: rocky-repos,
    epel-release, None (UBI's ubi.repo is owned by nothing)."""
    owners = {}
    for path in sorted({p for p in paths if p})[:MAX_REPOSITORIES]:
        stdout = reader.optional(["rpm", "-qf", "--qf", NAME_QF, path])
        names = [n for n in (stdout or "").splitlines() if n]
        owners[path] = _scrub(names[0], NAME_MAX) if names else None
    return owners


_PROVIDE = re.compile(r"^system-release\(releasever\)\s*=\s*(\S+)$")


def _system_release(reader):
    """(the package providing system-release(releasever), its version, the
    releasever it provides), each None when unknown."""
    stdout = reader.optional(
        ["rpm", "-q", "--whatprovides", RELEASEVER_PROVIDE, "--qf", RELEASE_QF]
    )
    rows = [line.split("|") for line in (stdout or "").splitlines() if line]
    rows = [r for r in rows if len(r) == 2 and all(r)]
    if not rows:
        return None, None, None
    name, version = rows[0]
    provides = reader.optional(["rpm", "-q", "--provides", name])
    releasever = None
    for line in (provides or "").splitlines():
        match = _PROVIDE.match(line.strip())
        if match:
            releasever = match.group(1)
            break
    return name, version, releasever


# --- Consistency --------------------------------------------------------------

SNAPSHOT_MAX_ENTRIES = 8192


def _reposdirs(main, version):
    """dnf's reposdir: the configuration's (comma or space separated), else
    the default."""
    raw = main.get("reposdir")
    if raw:
        return [d for d in re.split(r"[\s,]+", raw) if d]
    if version == 5:
        return list(DNF4_REPOSDIRS) + [DNF5_REPOSDIR]
    return list(DNF4_REPOSDIRS)


def _varsdirs(main):
    """dnf's varsdir: the configuration's (comma or space separated), else
    dnf 4's default, in dnf's order."""
    raw = main.get("varsdir")
    if raw:
        return [d for d in re.split(r"[\s,]+", raw) if d]
    return list(DNF4_VARSDIRS)


def _watched(version, main):
    """(the cache directory, the configuration directories) a read's two
    snapshots compare, from the main configuration that names them."""
    dirs = _reposdirs(main, version)
    if version == 5:
        return main.get("system_cachedir") or DNF5_CACHE, tuple(
            dirs + _varsdirs(main) + list(DNF5_CONF_DIRS)
        )
    return _dnf4_cache_dir(main), tuple(dirs + _varsdirs(main))


def _file_identity(path):
    st = apt_state._stat(_path(path))
    return (
        None if st is None else (st.st_mode, st.st_mtime_ns, st.st_ctime_ns, st.st_size)
    )


def _lock_files():
    """The version lock's files: dnf 4's plugin configuration, the list it
    names (and the default list), dnf5's versionlock.toml."""
    files = [VERSIONLOCK_CONF, VERSIONLOCK_LIST, VERSIONLOCK_TOML]
    conf = _ini_or_none(VERSIONLOCK_CONF) or {}
    named = conf.get("main", {}).get("locklist")
    if named and named not in files:
        files.append(named)
    return files


def _snapshot(cache_dir, config_dirs=(), locks=False):
    """What moves when dnf or rpm writes: the rpm database's files, and every
    file of the cache's repository directories (repomd.xml, the primary file
    whose mtime is dnf 4's confirmation, metalink.xml); and what moves when
    the configuration changes: dnf.conf and every file of the reposdir, the
    variables and the drop-ins, and (locks: the dnf reader's) the version
    lock's files (_lock_files), with its mode and ctime (a chmod changes
    neither mtime nor size). The yum reader shares it without the locks."""
    state = []
    for path in RPMDB_PATHS:
        for name in (path, path + "-wal"):
            st = apt_state._stat(_path(name))
            state.append((name, None if st is None else (st.st_mtime_ns, st.st_size)))
    state.append((DNF4_CONF, _file_identity(DNF4_CONF)))
    for path in _lock_files() if locks else ():
        state.append((path, _file_identity(path)))
    count = 0
    for directory in config_dirs:
        try:
            names = sorted(os.listdir(_path(directory)))
        except OSError as e:
            state.append((directory, e.errno))
            continue
        for name in names:
            count += 1
            if count > SNAPSHOT_MAX_ENTRIES:
                return state
            path = os.path.join(directory, name)
            state.append((path, _file_identity(path)))
    root = None if cache_dir is None else _path(cache_dir)
    try:
        dirs = [] if root is None else sorted(os.listdir(root))
    except OSError:
        dirs = []
    for directory in dirs:
        for sub in ("", "repodata"):
            base = os.path.join(root, directory, sub)
            try:
                names = sorted(os.listdir(base))
            except OSError:
                continue
            for name in names:
                count += 1
                if count > SNAPSHOT_MAX_ENTRIES:
                    return state
                st = apt_state._stat(os.path.join(base, name))
                if st is not None and stat.S_ISREG(st.st_mode):
                    state.append(
                        (f"{directory}/{sub}/{name}", (st.st_mtime_ns, st.st_size))
                    )
    return state


# --- The repository rows ------------------------------------------------------


def _repo_cache_dir(cache_dir, repo):
    """The cache directory of the repository's current source: dnf (4 and 5)
    names it `<id>-<the first 16 hex of the sha256 of the metalink, else the
    mirror list, else the first base URL>` (measured on every recording). A
    changed URL leaves the old directory behind, never read for the new one.
    None too when the cache is not known."""
    source = repo.source
    if not source or cache_dir is None:
        return None
    digest = hashlib.sha256(source.encode("utf-8")).hexdigest()[:16]
    return os.path.join(_path(cache_dir), f"{repo.id}-{digest}")


def _cached_mirrors(cache_dir, repo):
    """The mirror list dnf cached for a repository (its `mirrorlist` file)."""
    directory = _repo_cache_dir(cache_dir, repo)
    if directory is None:
        return []
    data = _read_file(os.path.join(directory, "mirrorlist"), CONFIG_MAX_BYTES)
    if data is None:
        return []
    return [
        line.strip()
        for line in data.decode("utf-8", "replace").splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]


def _repo_option(config, repo, name):
    value = config.repo(repo.id).get(name)
    return value.strip() if isinstance(value, str) else None


def _client_certificate(config, repo):
    """The repository's client certificate, its own or [main]'s; None when
    its options are unknown."""
    if not config.known(repo.id):
        return None
    return bool(_option(config, repo, "sslclientcert"))


def _repository_row(repo, config, owners, releasever, now, identities):
    key = repository_key(repo.id, repo.source or "")
    repo_id, name = repository_label(repo)
    identities.setdefault("repositories", {})[key] = [repo.date, repo.confirmed]
    return {
        "key": key,
        "id": repo_id,
        "name": name,
        "host": repository_host(repo.source),
        "scheme": repository_scheme(repo.source),
        "url_kind": repo.url_kind,
        "release_package": owners.get(repo.file),
        "releasever": _scrub(releasever, NAME_MAX),
        "has_metadata": repo.has_metadata,
        "date": _iso(repo.date),
        "confirmed_age_s": (
            None if repo.confirmed is None else _age(repo.confirmed, now)
        ),
        "metadata_expire_s": repo.expire,
        "client_certificate": _client_certificate(config, repo),
        "loaded": repo.loaded,
        "check": None,
    }


# --- Excludes and the version lock --------------------------------------------

_TOML_TABLE = re.compile(r"^\s*\[\[?\s*([^\]]+?)\s*\]\]?\s*(?:#.*)?$")
# The table headers read: a bare key, or the conditions dnf5 writes under a
# package. Any other (quoted, dotted) makes the lock list unknown.
_TOML_HEADER = re.compile(r"[A-Za-z0-9_-]+|packages\.conditions")
# A key line: its key (bare, quoted or dotted) up to the `=`.
_TOML_KEY = re.compile(
    r"""^\s*((?:[A-Za-z0-9_-]+|"[^"]*"|'[^']*')(?:\s*\.\s*(?:[A-Za-z0-9_-]+|"[^"]*"|'[^']*'))*)\s*="""
)
# The one spelling read: a bare `name`, a string with no escape.
_TOML_NAME = re.compile(r"""^\s*name\s*=\s*(?:"([^"\\]*)"|'([^']*)')\s*(?:#.*)?$""")


def _versionlock_dnf4():
    """The names in dnf 4's versionlock list, [] without the plugin, None when
    its configuration or its list exists but cannot be read (or parsed). A
    line is `[!]name-[epoch:]version-release.*`."""
    conf = _ini(VERSIONLOCK_CONF)
    if conf is None:
        return [] if _absent(_path(VERSIONLOCK_CONF)) else None
    main = conf.get("main", {})
    if not _flag(main.get("enabled"), True):
        return []
    path = main.get("locklist") or VERSIONLOCK_LIST
    data = _read_file(_path(path), CONFIG_MAX_BYTES)
    if data is None:
        return [] if _absent(_path(path)) else None
    names = []
    for line in data.decode("utf-8", "replace").splitlines():
        line = line.strip().lstrip("!")
        if not line or line.startswith("#"):
            continue
        parts = line.rsplit("-", 2)
        names.append(parts[0] if len(parts) == 3 else line)
    return names


def _versionlock_dnf5():
    """The package names of dnf5's versionlock.toml ([[packages]] name = ...),
    [] when absent, None when unreadable."""
    path = _path(VERSIONLOCK_TOML)
    data = _read_file(path, CONFIG_MAX_BYTES)
    if data is None:
        return [] if _absent(path) else None
    text = data.decode("utf-8", "replace")
    if '"""' in text or "'''" in text:
        # A multi-line string: its lines are not keys, which a line reader
        # cannot tell.
        return None
    names = []
    table = None
    for line in text.splitlines():
        header = _TOML_TABLE.match(line)
        if header:
            table = header.group(1)
            if not _TOML_HEADER.fullmatch(table):
                return None
            continue
        key = _TOML_KEY.match(line)
        if key is None:
            continue
        parts = [p.strip().strip("\"'") for p in key.group(1).split(".")]
        if table is None and parts[0] == "packages":
            # Packages written as an array or a dotted key at the top level.
            return None
        if table == "packages" and "\\" in key.group(1):
            # An escaped key (it may spell `name`): unknown, never shorter.
            return None
        if table != "packages" or "name" not in parts:
            continue
        match = _TOML_NAME.match(line)
        if not match:
            # A name the agent cannot read (a quoted or dotted key, an
            # escape, a multi-line string): the lock list is unknown, never
            # shorter.
            return None
        names.append(match.group(1) if match.group(1) is not None else match.group(2))
    return names


def _versionlock(version):
    """The version lock's names (dnf5's or dnf 4's), read once inside the
    consistent read (_State.locked): step 1's `excluded` and step 2's
    `withheld_by` then name the same list."""
    return _versionlock_dnf5() if version == 5 else _versionlock_dnf4()


def _excluded(config, repos, keys, version, locked):
    """[{pattern, kind, key}]: the main excludes (key null), each
    repository's own (its key), the version lock's names (locked, None
    unknown); None when the main configuration or the lock list cannot be
    read."""
    rows = _exclusion_rows(config, repos, keys, version, locked)
    if rows is None:
        return None, False
    out = []
    for kind, key, pattern in rows:
        scrubbed = _scrub(pattern)
        if scrubbed:
            out.append({"pattern": scrubbed, "kind": kind, "key": key or None})
    return out[:MAX_EXCLUDED], len(out) > MAX_EXCLUDED


def _exclusion_rows(config, repos, keys, version, locked):
    """The sorted (kind, key, pattern) rows of `_excluded`, uncut and as
    read ("" the main key), or None when unknown."""
    if not config.readable:
        return None
    if version == 4 and not all(config.known(r.id) for r in repos):
        # A repository's own excludes come from its file: one unread is an
        # unknown list, never a shorter one.
        return None
    if locked is None:
        return None
    rows = set()
    for option in ("exclude", "excludepkgs"):
        for pattern in _patterns(config.main.get(option)):
            rows.add(("exclude", "", pattern))
    for repo in repos:
        if version == 5:
            # repo info --json's exclude_pkgs: the repository's own.
            patterns = repo.excludes
        else:
            patterns = []
            for option in ("exclude", "excludepkgs"):
                patterns += _patterns(_repo_option(config, repo, option))
        for pattern in patterns:
            rows.add(("exclude", keys[repo.id], pattern))
    for name in locked:
        rows.add(("versionlock", "", name))
    if any("=" in p or redact(p) != p for _kind, _key, p in rows):
        # A configuration line read as a pattern (an indented
        # `proxy_password=...` continues the exclude above it): never sent,
        # and the list is unknown, never shorter.
        return None
    return sorted(rows)


# An include list keeps only what it names from a repository (dnf 4 and 5
# alike), and the lifted reads lift it with the excludes: step 2 then reads
# its exclusions as unknown. `include` too, should a dnf read it as the
# alias: unknown is the safe side.
INCLUDE_OPTIONS = ("includepkgs", "include")


def _includes_set(config, repos, version):
    """True when [main] or an enabled repository sets an include list
    (dnf5's repository ones from repo info --json's include_pkgs)."""
    if any(_patterns(config.main.get(o)) for o in INCLUDE_OPTIONS):
        return True
    for repo in repos:
        if version == 5:
            if repo.includes:
                return True
        elif any(_patterns(_repo_option(config, repo, o)) for o in INCLUDE_OPTIONS):
            return True
    return False


# --- repo_errors (E14) --------------------------------------------------------


def _read_tail(path, limit):
    """(the last `limit` bytes of a regular file, from its first whole line;
    True when the read started at the file's start), None when unreadable."""
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None
        start = max(0, st.st_size - limit)
        with os.fdopen(fd, "rb") as handle:
            fd = None
            handle.seek(start)
            data = handle.read(limit)
    except OSError:
        return None
    finally:
        if fd is not None:
            os.close(fd)
    if start > 0:
        _partial, newline, rest = data.partition(b"\n")
        data = rest if newline else b""
    return data.decode("utf-8", "replace"), start == 0


_CURL_CLASSES = {
    5: "dns",
    6: "dns",
    7: "connect",
    28: "timeout",
    35: "tls",
    51: "tls",
    52: "connect",
    53: "tls",
    54: "tls",
    55: "connect",
    56: "connect",
    58: "tls",
    59: "tls",
    60: "tls",
    64: "tls",
    66: "tls",
    77: "tls",
    80: "tls",
    82: "tls",
    83: "tls",
    90: "tls",
    91: "tls",
}
_CURL = re.compile(r"Curl (?:error|code) \((\d+)\)")
_STATUS = re.compile(r"Status code: (\d{3})\b")


def failure_class(text):
    """A failure's class from dnf's or librepo's words: http_<status>,
    dns, connect, tls, timeout, or None when they name none of them."""
    match = _STATUS.search(text)
    if match:
        return "http_" + match.group(1)
    match = _CURL.search(text)
    if match:
        return _CURL_CLASSES.get(int(match.group(1)), "other")
    return None


# dnf 4 (dnf.log): every process opens with this line.
_DNF4_PROCESS = "--- logging initialized ---"
_DNF4_ERRORS_FOR = re.compile(
    r"Errors during downloading metadata for repository '(.+)':$"
)
_DNF4_FAILED = re.compile(r"Failed to download metadata for repo '([^']+)'")
_DNF4_LINE = re.compile(r"^\S+ (?P<level>[A-Z]+) (?P<message>.*)$")
# dnf5 (dnf5.log): `<time> [<pid>] <LEVEL> <message>`.
_DNF5_LINE = re.compile(r"^\S+ \[(?P<pid>\d+)\] (?P<level>[A-Z]+) (?P<message>.*)$")
_DNF5_PROCESS = "--- DNF5 launched with arguments: "
_DNF5_TRANSFER = re.compile(r" for ([a-z][a-z0-9+.-]*://\S+)")
_DNF5_FAILED = (
    re.compile(r'^Error loading repo "(.+)" \(skipping due to'),
    re.compile(r'Failed to download metadata .*for repository "(.+)"'),
)


def parse_log(text, version, prefixes):
    """(failures by repository id: [(time, process, class)], the first time
    read). prefixes maps a repository id to its URLs, so dnf5's transfer
    errors, which name a URL and no repository, give its class. dnf5's lines
    name their process (PID): two dnf5 processes logging at once keep their
    own transfers and refresh."""
    failures = {}
    first = None
    process = 0
    pending = None
    transfers = []
    # dnf5: PID -> [process number, its transfer errors].
    running = {}
    line_re = _DNF5_LINE if version == 5 else _DNF4_LINE
    marker = _DNF5_PROCESS if version == 5 else _DNF4_PROCESS
    for line in text.splitlines():
        when = parse_log_time(line)
        if when is None:
            if pending is not None:
                klass = failure_class(line)
                if klass is not None:
                    pending[2] = klass
            continue
        if first is None:
            first = when
        match = line_re.match(line)
        message = match.group("message") if match else ""
        if version == 5:
            pid = match.group("pid") if match else ""
            if message.startswith(marker) or pid not in running:
                # A new process, or one whose start is before what was read.
                process += 1
                running[pid] = [process, []]
                if message.startswith(marker):
                    continue
            current, transfers = running[pid]
        elif message.startswith(marker):
            process += 1
            pending = None
            continue
        if version == 5:
            klass = failure_class(message)
            targets = _DNF5_TRANSFER.findall(message)
            if klass is not None and targets:
                transfers.append((targets[-1], klass))
                continue
            for pattern in _DNF5_FAILED:
                failed = pattern.search(message)
                if failed:
                    repo_id = failed.group(1)
                    failures.setdefault(repo_id, []).append(
                        [when, current, _attributed(transfers, prefixes.get(repo_id))]
                    )
                    break
            continue
        errors = _DNF4_ERRORS_FOR.search(message)
        if errors:
            pending = [when, process, None]
            failures.setdefault(errors.group(1), []).append(pending)
            continue
        failed = _DNF4_FAILED.search(message)
        if failed:
            failures.setdefault(failed.group(1), []).append(
                [when, process, failure_class(message)]
            )
        pending = None
    return failures, first


def _attributed(transfers, prefixes):
    """The class of the last transfer error of this process on one of the
    repository's URLs, None when there is none."""
    for url, klass in reversed(transfers):
        for prefix in prefixes or ():
            if url == prefix or url.startswith(prefix.rstrip("/") + "/"):
                return klass
    return None


def fold_repo_errors(failures, first, repos, keys, now, identities):
    """One entry per repository key (E14): the failures since dnf's last
    confirmation of it (its run), within LOG_WINDOW of now."""
    window_start = now - LOG_WINDOW
    read_start = window_start if first is None else max(first, window_start)
    rows = []
    for repo in repos:
        events = [
            e
            for e in failures.get(repo.id, [])
            if e[0] >= window_start
            and (repo.confirmed is None or e[0] > repo.confirmed)
        ]
        if not events:
            continue
        events.sort(key=lambda e: e[0])
        since, last = events[0][0], events[-1][0]
        last_process = events[-1][1]
        # The class of its last failure: the last refresh's (a dnf 4 refresh
        # logs several lines, one naming the class), never an older one's.
        klass = next(
            (e[2] for e in reversed(events) if e[1] == last_process and e[2]),
            "other",
        )
        key = keys[repo.id]
        identities.setdefault("repo_errors", {})[key] = [since, last]
        rows.append(
            {
                "key": key,
                "class": klass,
                "last_failure_age_s": _age(last, now),
                "run_since_age_s": _age(since, now),
                "run_complete": repo.confirmed is not None
                and repo.confirmed >= read_start,
                "refreshes": len({e[1] for e in events}),
            }
        )
    rows.sort(key=lambda r: r["key"])
    return rows[:MAX_REPO_ERRORS], len(rows) > MAX_REPO_ERRORS


def _url_prefixes(repo, cache_dir):
    prefixes = [u for u in (repo.metalink, repo.mirrorlist) if u]
    prefixes += repo.baseurls
    prefixes += _cached_mirrors(cache_dir, repo)
    return prefixes


def _dnf5_drop_ins():
    """dnf5's main configuration drop-ins in the order it loads them: by
    name, one in the first directory hiding the same name in the other."""
    paths = {}
    for directory in reversed(DNF5_CONF_DIRS):
        try:
            names = os.listdir(_path(directory))
        except OSError:
            continue
        paths.update((n, f"{directory}/{n}") for n in names if n.endswith(".conf"))
    return [paths[name] for name in sorted(paths)]


def _log_path(version):
    """root's dnf log: in [main]'s logdir=, else in /var/log (#418). Read
    from the files, dnf.conf last, as dnf5 does: its dump, run as the
    agent's user, names that user's own directory. None for a relative
    logdir= or one holding a variable: a directory the agent cannot name."""
    default = DNF5_LOG if version == 5 else DNF4_LOG
    logdir = os.path.dirname(default)
    for path in (_dnf5_drop_ins() if version == 5 else []) + [DNF4_CONF]:
        logdir = (_ini(path) or {}).get("main", {}).get("logdir", logdir)
    if not logdir.startswith("/") or "$" in logdir:
        return None
    return os.path.join(logdir, os.path.basename(default))


def _repo_errors(version, repos, keys, cache_dir, now, identities):
    path = _log_path(version)
    tail = None if path is None else _read_tail(_path(path), LOG_READ_BYTES)
    if tail is None:
        return None, False
    text, _whole = tail
    prefixes = {}
    if version == 5:
        prefixes = {r.id: _url_prefixes(r, cache_dir) for r in repos}
    failures, first = parse_log(text, version, prefixes)
    return fold_repo_errors(failures, first, repos, keys, now, identities)


# --- The reboot (E2, E25) -----------------------------------------------------


def _show(text):
    values = {}
    for line in (text or "").splitlines():
        key, sep, value = line.partition("=")
        if sep:
            values[key.strip()] = value.strip()
    return values


def _boot_time(reader):
    """needs-restarting's boot time: systemd's UnitsLoadStartTimestamp, else
    the later of /proc/1's mtime and /proc/stat's btime."""
    shown = _show(reader.optional(BOOT_ARGV))
    when = parse_systemd_time(shown.get("UnitsLoadStartTimestamp"))
    if when is not None:
        return when
    candidates = []
    st = apt_state._stat(_path(PROC_1))
    if st is not None:
        candidates.append(int(st.st_mtime))
    data = _read_file(_path(PROC_STAT), CONFIG_MAX_BYTES)
    for line in (data or b"").decode("ascii", "replace").splitlines():
        if line.startswith("btime "):
            value = _int(line[6:])
            if value is not None:
                candidates.append(value)
    return max(candidates) if candidates else None


def _core_names():
    """needs-restarting's core packages plus every name in
    /etc/dnf/plugins/needs-restarting.d/*.conf; None when that directory or
    one of its files exists but cannot be read (the list is then unknown,
    never shorter)."""
    names = set(CORE_PACKAGES)
    directory = _path(NEEDS_RESTARTING_DIR)
    try:
        entries = sorted(os.listdir(directory))
    except FileNotFoundError:
        entries = []
    except OSError:
        return None
    for entry in entries:
        if not entry.endswith(".conf"):
            continue
        data = _read_file(os.path.join(directory, entry), CONFIG_MAX_BYTES)
        if data is None:
            return None
        for line in data.decode("utf-8", "replace").splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                names.add(line)
    return names


def _kernel(release, owner, packages):
    """The running kernel: its release (shown only), the package owning its
    files with that package's EVR (E25, read in the consistent read), and
    every installed EVR of that name and arch, unordered (E2: the server
    orders rpm versions)."""
    installed = []
    if owner is not None and packages is not None:
        installed = sorted(
            {evr for name, arch, evr, _t in packages if (name, arch) == owner[:2]}
        )
    return {
        "release": _scrub(release),
        "owner": (
            None
            if owner is None
            else {
                "name": _scrub(owner[0], NAME_MAX),
                "arch": _scrub(owner[1], NAME_MAX),
                "evr": _scrub(owner[2]),
            }
        ),
        "installed": [_scrub(v) for v in installed[:MAX_KERNELS]],
        "installed_truncated": len(installed) > MAX_KERNELS,
    }


def _reboot(state, boot, now, identities):
    """needs-restarting -r's rule from rpm alone (probe 11, probe 14): a core
    package installed after the boot (`boot`, _boot_time's). None when rpm,
    the boot time or the core package list cannot be read."""
    packages = state.packages
    container = state.container
    identities["boot_time"] = boot
    core = _core_names()
    if not packages or boot is None or core is None:
        # An empty rpm listing is no evidence: no host runs without packages.
        return None, False
    after = sorted(
        {
            (name, installed)
            for name, _arch, _evr, installed in packages
            if name in core and installed > boot
        },
        key=lambda item: item[1],
    )
    names = sorted({name for name, _t in after})
    since = after[0][1] if after else None
    identities["reboot_since"] = since
    return (
        {
            "required": bool(after),
            "since_age_s": None if since is None else _age(since, now),
            "pkgs": [_scrub(n, NAME_MAX) for n in names[:MAX_REBOOT_PKGS]],
            "container": container,
            "kernel": (
                None
                if container
                else _kernel(state.kernel_release, state.kernel_owner, packages)
            ),
        },
        len(names) > MAX_REBOOT_PKGS,
    )


# --- periodic (E39) -----------------------------------------------------------


def _periodic_units(reader, version):
    """The metadata timer and its service as systemd shows them: the first of
    MAKECACHE_UNITS whose timer exists (a unit systemd does not know shows an
    empty UnitFileState). None when systemd cannot be asked (a container
    without it) or no such timer exists: unknown, never "disabled"."""
    for unit in MAKECACHE_UNITS[version]:
        timer = reader.optional(_timer_argv(unit))
        service = reader.optional(_service_argv(unit))
        if timer is None or service is None:
            return None
        timer = _show(timer)
        if timer.get("UnitFileState"):
            return timer, _show(service)
    return None


def _periodic(units, config, boot, now, identities):
    """dnf-makecache's timer and its last attempt (never a success: that is
    the newest repository confirmation, E39), from _periodic_units'. None
    when they are unknown."""
    if units is None:
        return None
    timer, service = units
    triggered = parse_systemd_time(timer.get("LastTriggerUSec"))
    exited = parse_systemd_time(service.get("ExecMainExitTimestamp"))
    identities["timer_last_trigger"] = triggered
    identities["service_exit"] = exited
    sync = _int(config.main.get("metadata_timer_sync"))
    if sync is None and "metadata_timer_sync" not in config.main:
        sync = 10800
    return {
        "timer_unit_file_state": _scrub(timer.get("UnitFileState") or None, NAME_MAX),
        "timer_last_trigger_age_s": None if triggered is None else _age(triggered, now),
        "service_result": _scrub(service.get("Result") or None, NAME_MAX),
        "service_exit_status": _int(service.get("ExecMainStatus")),
        "service_exit_age_s": None if exited is None else _age(exited, now),
        "metadata_timer_sync_s": sync,
        "boot_age_s": None if boot is None else _age(boot, now),
    }


# --- subscription (E15), release (E5, E33), the system (E12) -----------------


def _subscription(osr, plugin_conf=SUBMAN_PLUGIN_CONF, yum_rule=False):
    """RHEL only: subscription-manager installed, the consumer certificate
    present / absent / unknown (a stat, never a read: any error but ENOENT is
    unknown), its package manager plugin (plugin_conf: dnf's, or yum's)
    enabled. yum_rule: what yum 3 loads, a plugin only when its
    configuration exists and sets `enabled` (BoolOption(False)); an
    unreadable one stays unknown."""
    if osr.get("ID", "").lower() != "rhel":
        return _ABSENT
    try:
        os.stat(_path(CONSUMER_CERT))
        cert = "present"
    except FileNotFoundError:
        cert = "absent"
    except OSError:
        cert = "unknown"
    conf = _ini_or_none(plugin_conf) if yum_rule else _ini(plugin_conf)
    if yum_rule:
        if conf is None:
            plugin = False if _absent(_path(plugin_conf)) else None
        else:
            plugin = _flag(conf.get("main", {}).get("enabled"), False)
    else:
        # dnf loads a plugin whose configuration sets no `enabled`.
        plugin = (
            None if conf is None else _flag(conf.get("main", {}).get("enabled"), True)
        )
    return {
        "manager_installed": os.path.exists(_path(SUBSCRIPTION_MANAGER)),
        "consumer_certificate": cert,
        "plugin_enabled": plugin,
    }


def _machine():
    return os.uname().machine


def _basearch(config, version):
    """dnf's $basearch: dnf5's own, else a vars file, else the machine (the
    agent ships for x86_64 and aarch64 only, each its own basearch)."""
    value = config.variables.get("basearch")
    if value is not None:
        # An empty one is dnf's value too (#408), shipped null.
        return _scrub(value, NAME_MAX)
    machine = _machine()
    return machine if machine in ("x86_64", "aarch64") else None


# --- Repository checks (A1 for rpm, E3, E11, E32) -----------------------------

_MM_TIMESTAMP = re.compile(r"<(?:\w+:)?timestamp>\s*(\d+)\s*</(?:\w+:)?timestamp>")
_MM_FILE = re.compile(r'<file\s+name="repomd\.xml"\s*>')
_MM_ALTERNATES = re.compile(
    r"<(?:\w+:)?alternates>((?:(?!</?(?:\w+:)?alternates>).)*)</(?:\w+:)?alternates>",
    re.S,
)


def parse_metalink(body):
    """(the current repomd timestamp, [alternates]) of a MirrorManager
    metalink's repomd.xml entry, read with patterns (the body is cut at
    CHECK_READ_BYTES, never a whole document)."""
    match = _MM_FILE.search(body)
    if not match:
        return None, []
    entry = body.partition(match.group(0))[2].partition("</file>")[0]
    alternates = []
    block = _MM_ALTERNATES.search(entry)
    if block:
        alternates = [int(t) for t in _MM_TIMESTAMP.findall(block.group(1))]
        entry = _MM_ALTERNATES.sub("", entry, count=1)
    current = _MM_TIMESTAMP.search(entry)
    return (int(current.group(1)) if current else None), alternates[:MAX_ALTERNATES]


# Where a read of the document may stop: a repomd.xml's closing tag, or past
# the metalink entry's dates (MirrorManager writes them, then <resources>).
_REPOMD_END = re.compile(r"</(?:\w+:)?repomd\s*>|<(?:\w+:)?repomd\b[^<>]*/>")
_MM_ENTRY_END = re.compile(r"<(?:\w+:)?resources\b|</(?:\w+:)?file\s*>")


def read_whole(kind, body, whole=True):
    """False when the body was cut (the fetch reads at most CHECK_READ_BYTES,
    within its deadline) before what the check reads: a cut repomd.xml may
    lack its newest timestamp, a cut metalink entry reads an alternate as
    the current one. whole: the fetch read the body to its end; a metalink
    with no repomd.xml entry was read whole only then (cut before it, its
    entry may be still to come)."""
    if kind == "metalink":
        match = _MM_FILE.search(body)
        if match is None:
            return whole
        return bool(_MM_ENTRY_END.search(body, match.end()))
    return bool(_REPOMD_END.search(body))


def parse_repomd(body):
    """The newest <timestamp> of a repomd.xml, None without one."""
    stamps = [int(t) for t in _MM_TIMESTAMP.findall(body)]
    return max(stamps) if stamps else None


def _check(
    outcome,
    status=None,
    remote=None,
    alternates=None,
    compared=None,
    reason=None,
    detail=None,
):
    return {
        "outcome": outcome,
        "status": status,
        "remote_date": _iso(remote),
        "alternate_dates": [_iso(a) for a in alternates or []],
        "compared_date": _iso(compared),
        "reason": reason,
        "detail": detail,
    }


def _rebuilt(url):
    """The URL the check sends (E3, E32): HTTPS; on a MirrorManager host the
    query rebuilt from `repo` and `arch` alone. (url, None) or (None, the
    reason it is not checkable)."""
    split = _split(url)
    if split is None:
        return None, "scheme"
    scheme = split.scheme.lower()
    if scheme == "file":
        return None, "file"
    if split.username is not None or split.password is not None:
        return None, "userinfo"
    if scheme != "https":
        return None, "plain_http" if scheme == "http" else "scheme"
    if not split.hostname:
        return None, "scheme"
    host = split.hostname.lower()
    query = ""
    if host in MIRRORMANAGER_HOSTS:
        pairs = sorted(
            (k, v)
            for k, v in parse_qsl(split.query, keep_blank_values=True)
            if k in MIRRORMANAGER_SELECTOR
        )
        query = urlencode(pairs)
    elif split.query:
        return None, "query"
    return urlunsplit(("https", split.netloc, split.path, query, "")), None


def _check_url(repo, cache_dir):
    """(the URL to GET, "metalink" or "repomd", None) or (None, None, the
    reason it is not checkable)."""
    if repo.metalink:
        url, why = _rebuilt(repo.metalink)
        return url, "metalink", why
    candidates = list(repo.baseurls)
    if repo.mirrorlist and not candidates:
        candidates = _cached_mirrors(cache_dir, repo)
        if not candidates:
            return None, None, "no_mirror"
    why = "no_url"
    for candidate in candidates:
        url, reason = _rebuilt(candidate.rstrip("/") + "/repodata/repomd.xml")
        if url is not None:
            return url, "repomd", None
        # The first reason seen, unless a later candidate is https.
        why = reason if why == "no_url" else why
    return None, None, why


def _proxy(config, repo):
    """(proxy URL or None, skip reason or None), dnf's: the repository's
    `proxy` (`_none_` for none) before [main]'s; a proxy with a user name or
    a scheme other than http(s) is not used, the check skipped."""
    options = config.repo(repo.id)
    value = options.get("proxy")
    username = options.get("proxy_username")
    if value is None:
        value = config.main.get("proxy")
    if username is None:
        username = config.main.get("proxy_username")
    value = (value or "").strip()
    if not value or value.lower() == "_none_":
        return None, None
    if (username or "").strip():
        return None, "proxy_credentials"
    try:
        split = urlsplit(value)
        split.port
    except ValueError:
        return None, "proxy_scheme"
    if split.scheme.lower() not in ("http", "https") or not split.hostname:
        return None, "proxy_scheme"
    if split.username is not None or split.password is not None:
        return None, "proxy_credentials"
    return value, None


def _option(config, repo, name):
    """A repository's option, else [main]'s (dnf's inheritance)."""
    value = _repo_option(config, repo, name)
    if value is None:
        value = (config.main.get(name) or "").strip()
    return value


def _not_checkable(config, repo):
    """Why an anonymous, verifying GET would prove nothing for a repository
    dnf fetches otherwise: HTTP credentials (an anonymous GET reads 401), or
    TLS verification off (a certificate the agent rejects). None otherwise."""
    if _option(config, repo, "username") or _option(config, repo, "password"):
        return "credentials"
    if _option(config, repo, "sslverify").lower() in ("0", "false", "no", "off"):
        return "no_verify"
    return None


def _verify(config, repo):
    configured = _option(config, repo, "sslcacert")
    for path in (configured,) + SYSTEM_CA_BUNDLES:
        if path and os.path.isfile(_path(path)):
            return _path(path)
    import certifi

    return certifi.where()


def check_targets(repos, rows, config, cache_dir):
    """One target per repository row: what its check GETs, or why not."""
    targets = []
    for repo, row in zip(repos, rows):
        target = {
            "key": row["key"],
            "url": None,
            "kind": None,
            "detail": None,
            "proxy": None,
            "verify": None,
            "compared": repo.date,
        }
        if row["client_certificate"]:
            target["detail"] = "client_certificate"
        else:
            url, kind, why = _check_url(repo, cache_dir)
            proxy, skip = (
                _proxy(config, repo)
                if config.known(repo.id)
                else (None, "config_unreadable")
            )
            skip = skip or _not_checkable(config, repo)
            if why or skip:
                target["detail"] = why or skip
            else:
                target.update(
                    url=url, kind=kind, proxy=proxy, verify=_verify(config, repo)
                )
        targets.append(target)
    return targets


def check_repository(target, now, run_deadline=None, check_deadline=None):
    """One repository's check: an unconditional GET of its metalink or
    repomd.xml (E11), within CHECK_TIMEOUT (from now, or the caller's
    check_deadline: yum's mirror-list check spends one across its two
    requests) and what is left of the run, redirects followed only on the
    same host over HTTPS, their query never extended (E32)."""
    compared = target["compared"]
    if check_deadline is None:
        deadline = time.monotonic() + CHECK_TIMEOUT
    else:
        deadline = check_deadline
    if run_deadline is not None:
        deadline = min(deadline, run_deadline)
    headers = {"User-Agent": f"fivenines-agent/{VERSION} (dnf repository check)"}
    url = target["url"]
    origin = apt_state._origin(urlsplit(url))
    for _hop in range(MAX_REDIRECTS + 1):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            if run_deadline is not None and run_deadline <= deadline:
                return _check("skipped", compared=compared, reason="budget")
            return _check("error", compared=compared, reason="timeout")
        try:
            # A cut body is told by its content (read_whole); the flag says
            # whether the run's remainder cut it.
            status, response_headers, body, whole = apt_state._bounded_fetch(
                url,
                headers,
                target["proxy"],
                remaining,
                target["verify"],
                target["key"],
            )
        except apt_state.FetchStalled:
            return _check("skipped", compared=compared, reason="stalled")
        except apt_state.CheckFailure as failure:
            if (
                failure.reason == "timeout"
                and run_deadline is not None
                and run_deadline <= deadline
            ):
                return _check("skipped", compared=compared, reason="budget")
            return _check("error", compared=compared, reason=failure.reason)
        if status in apt_state._REDIRECTS and response_headers.get("location"):
            following = urlsplit(urljoin(url, response_headers["location"]))
            if (
                following.scheme.lower() != "https"
                or following.username is not None
                or following.password is not None
                or apt_state._origin(following) != origin
                or (following.query and following.query != urlsplit(url).query)
            ):
                return _check(
                    "error", status=status, compared=compared, reason="redirect"
                )
            url = urlunsplit(following._replace(fragment=""))
            continue
        if status != 200:
            return _check("http_error", status=status, compared=compared)
        text = body.decode("utf-8", "replace")
        if not read_whole(target["kind"], text, whole):
            if (
                not whole
                and len(body) < apt_state.CHECK_READ_BYTES
                and run_deadline is not None
                and run_deadline <= deadline
            ):
                # The run's remainder cut it, not the repository (as apt).
                return _check("skipped", compared=compared, reason="budget")
            return _check("rejected", status=200, compared=compared, reason="truncated")
        if target["kind"] == "metalink":
            remote, alternates = parse_metalink(text)
        else:
            remote, alternates = parse_repomd(text), []
        if remote is None:
            return _check("rejected", status=200, compared=compared, reason="no_date")
        if remote > now + FUTURE_DATE_TOLERANCE or _iso(remote) is None:
            return _check(
                "rejected", status=200, compared=compared, reason="future_date"
            )
        return _check(
            "answered",
            status=200,
            remote=remote,
            alternates=alternates,
            compared=compared,
        )
    return _check("error", compared=compared, reason="redirect")


def _checked(target, run_deadline):
    try:
        return check_repository(target, _now(), run_deadline)
    except Exception as e:
        log(f"dnf_state: repository check failed: {type(e).__name__}", "debug")
        return _check("error", compared=target["compared"], reason="protocol")


class RepositoryChecks(apt_state.RepositoryChecks):
    """apt_state's schedule (every 6 h, or a repository new since), dnf's
    checks."""

    def run(self, targets, budget=CHECK_RUN_BUDGET):
        results = {}
        run_deadline = time.monotonic() + budget
        for target in targets[:MAX_CHECKS]:
            if target["url"] is None:
                results[target["key"]] = _check(
                    "skipped",
                    compared=target["compared"],
                    reason="not_checkable",
                    detail=target["detail"],
                )
            elif run_deadline - time.monotonic() < CHECK_MIN_TIME:
                results[target["key"]] = _check(
                    "skipped", compared=target["compared"], reason="budget"
                )
            else:
                results[target["key"]] = _checked(target, run_deadline)
        self.results = results
        self.run_id = apt_state._new_run_id()
        self.ran_at = time.monotonic()


# --- The byte budget (E30) ----------------------------------------------------

# Lower-cased: dnf prints `Important`, some feeds `important` or `Medium`.
SEVERITY_RANK = {"critical": 4, "important": 3, "moderate": 2, "medium": 2, "low": 1}


def _body_size(payload):
    """The body's bytes as the synchronizer serialises it, without
    package_events (they keep their own budget)."""
    body = {k: v for k, v in payload.items() if k != "package_events"}
    return len(json.dumps(body).encode("utf-8"))


def _survivor(advisories):
    """The advisory a cut keeps: the most severe, then the lowest id,
    whatever the list's order."""

    def rank(advisory):
        if not isinstance(advisory, dict):
            return (1, 0, True, "")
        ident = advisory.get("id")
        severity = _severity_rank(advisory.get("severity"))
        return (0, -severity, ident is None, str(ident))

    return min(advisories, key=rank)


def fit_budget(payload, budget=None):
    """Keep the body under budget (E30, BODY_BUDGET_BYTES by default, read
    at the call), deterministically: over it, each upgrade row (install and
    excluded) keeps one advisory (upgrade.truncated.advisories), then policy
    rows are cut from
    the end of their name order (policy.truncated) until it fits. Runs
    before the section hashes."""
    if budget is None:
        budget = BODY_BUDGET_BYTES
    if _body_size(payload) <= budget:
        return payload
    upgrade = payload.get("upgrade")
    if isinstance(upgrade, dict):
        cut = False
        for part in ("install", "excluded"):
            rows = upgrade.get(part)
            for row in rows if isinstance(rows, list) else ():
                advisories = row.get("advisories") if isinstance(row, dict) else None
                if isinstance(advisories, list) and len(advisories) > 1:
                    row["advisories"] = [_survivor(advisories)]
                    cut = True
        if cut:
            truncated = upgrade.get("truncated")
            if not isinstance(truncated, dict):
                truncated = upgrade["truncated"] = {}
            truncated["advisories"] = True
    size = _body_size(payload)
    policy = payload.get("policy")
    if (
        size <= budget
        or not isinstance(policy, dict)
        or not isinstance(policy.get("rows"), list)
    ):
        return payload
    rows = sorted(
        policy["rows"],
        key=lambda r: (
            (str(r.get("name")), str(r.get("arch")))
            if isinstance(r, dict)
            else ("", "")
        ),
    )
    # Each row costs its JSON plus its ", " separator: drop from the end
    # until the estimate fits, then re-measure and go on one by one.
    excess = size - budget
    while rows and excess > 0:
        excess -= len(json.dumps(rows.pop()).encode("utf-8")) + 2
    policy["rows"] = rows
    policy["truncated"] = True
    while rows and _body_size(payload) > budget:
        rows.pop()
    return payload


# --- Step 2: upgrade and policy (DNF.5) ---------------------------------------

MAX_UPGRADE = 5000
MAX_POLICY = 10000
MAX_ADVISORIES = 8

# dnf 4 lifts its excludes and the version lock with two options (probe 16);
# dnf5 with one, which lifts both (measured on dnf5 5.4: `disable_excludes=all`
# names a repository there, and `versionlock` is no option).
LIFT_DNF4 = ("--disableexcludes=all", "--disableplugin=versionlock")
LIFT_DNF5 = "--setopt=disable_excludes=*"

# dnf 4's check-update prints two `Security: ...` lines on stdout, after the
# rows, when an installed kernel carrying a security advisory is newer than
# the running one (cli._check_running_kernel, gated on this option): turned
# off, the output is the rows alone (measured byte for byte on dnf 4.7 to
# 4.20 against the recordings).
NO_KERNEL_CHECK = "--setopt=autocheck_running_kernel=False"

# Where dnf 4's default pluginpath lives: dnf.const.PLUGINPATH is
# <get_python_lib()>/dnf-plugins, the site-packages holding dnf itself
# (python3.6 on EL 8, 3.9 on EL 9 and AL2023, 3.12 on EL 10).
DNF4_PYTHON_LIB = "/usr/lib"
VERSIONLOCK_MODULE = "versionlock.py"

# rpm's pseudo-packages for imported keys: no software, a key id as version.
GPG_PUBKEY = "gpg-pubkey"

# dnf 4's answer to `list --extras` with no extra package.
_NO_MATCH = "Error: No matching Packages to list"

ADVISORY_TYPES = ("security", "bugfix", "enhancement", "newpackage")
_DNF4_LABELS = ("bugfix", "enhancement", "newpackage")
# Severities that say none: dnf5 prints "None" or "", dnf 4 "Unknown/Sec."
# for a security advisory whose severity is outside its four.
_NO_SEVERITY = ("", "none", "unknown")

# The last failure logged per step 2 read, so a host where one keeps
# failing logs it at error once, then at debug while it stays the same.
_pending_failures: dict[str, str] = {}


class _Step2:
    """What one step 2 command answered: stdout, or None when it failed (a
    non-zero exit dnf does not mean, a timeout, a command that cannot start),
    and whether it wrote on stderr (no step 2 read of any probed dnf does:
    a line there makes its section incomplete)."""

    def __init__(self, stdout, stderr=False, status=0):
        self.stdout = stdout
        self.stderr = stderr
        self.status = status


def _run_step2(reader, argv, label, codes=(0,), quiet=None):
    """A step 2 command's _Step2. codes: the exit statuses that answer;
    quiet: (status, stderr) that answers with nothing (dnf 4's `list
    --extras` with no extra package). Logged once at error per failure;
    the failure is forgotten only once the output parsed (_parsed)."""
    try:
        rc, out, err = reader.run(argv, pending=True)
    except DnfStateError as e:
        detail = e.reason
    else:
        if rc in codes:
            return _Step2(out, bool(err.strip()), rc)
        if quiet is not None and (rc, err.strip()) == quiet:
            return _Step2("")
        detail = f"exit status {rc}"
    message = f"dnf_state: {label} not read: {detail}"
    repeated = _pending_failures.get(label) == message
    _pending_failures[label] = message
    log(message, "debug" if repeated else "error")
    return _Step2(None)


def _split_name_arch(text):
    name, dot, arch = text.rpartition(".")
    if not dot or not name or not arch:
        return None
    return name, arch


def _token_rows(lines, width):
    """Rows of `width` whitespace-separated words, a row dnf wrapped (a name
    too long for its column) joined back; None when the words do not fall
    into rows (output the agent does not know)."""
    rows = []
    words = []
    for line in lines:
        if not line.strip():
            if words:
                return None
            continue
        words += line.split()
        if len(words) < width:
            continue
        if len(words) > width:
            return None
        rows.append(words)
        words = []
    return None if words else rows


def parse_check_update(text):
    """dnf 4's `check-update`: ([(name, arch, evr, repo id)], obsoleting),
    obsoleting the set of its Obsoleting Packages block's lines, each with
    its blanks collapsed (dnf pads the columns to the read's widest name),
    empty when the block lists nothing (an upgrade check-update does not
    list as a row); None when it does not read."""
    lines = text.splitlines()
    obsoleting = frozenset()
    for index, line in enumerate(lines):
        if line.strip() == "Obsoleting Packages":
            lines, block = lines[:index], lines[index:]
            obsoleting = frozenset(
                " ".join(rest.split()) for rest in block[1:] if rest.strip()
            )
            break
    rows = _token_rows(lines, 3)
    if rows is None:
        return None
    out = []
    for name_arch, evr, repo in rows:
        split = _split_name_arch(name_arch)
        if split is None:
            return None
        out.append((split[0], split[1], evr, repo))
    return out, obsoleting


def parse_extras_dnf4(text):
    """dnf 4's `list --extras`: {(name, arch): {evr}}; None when it does not
    read."""
    lines = text.splitlines()
    if lines and lines[0].strip() == "Extra Packages":
        lines = lines[1:]
    elif any(line.strip() for line in lines):
        return None
    rows = _token_rows(lines, 3)
    if rows is None:
        return None
    extras = {}
    for name_arch, evr, _repo in rows:
        split = _split_name_arch(name_arch)
        if split is None:
            return None
        extras.setdefault(split, set()).add(evr)
    return extras


def _json_list(text, key):
    """dnf5's {key: [rows]}: the rows, [] for exactly `{}` (dnf5's answer
    with none), None for anything else: an object without the key is
    another schema, never 'none'."""
    try:
        data = json.loads(text)
    except ValueError:
        return None
    if data == {}:
        return []
    if not isinstance(data, dict):
        return None
    rows = data.get(key)
    return rows if isinstance(rows, list) else None


def _dnf5_package(row):
    if not isinstance(row, dict):
        return None
    fields = [row.get(k) for k in ("name", "arch", "evr")]
    if not all(isinstance(f, str) and f for f in fields):
        return None
    repo = row.get("repository")
    return (*fields, repo if isinstance(repo, str) else "")


def parse_check_upgrade(text):
    """dnf5's `check-upgrade --json`: [(name, arch, evr, repo id)], None when
    it does not read."""
    rows = _json_list(text, "upgrades")
    if rows is None:
        return None
    out = [_dnf5_package(row) for row in rows]
    return None if None in out else out


def parse_extras_dnf5(text):
    rows = _json_list(text, "extra_packages")
    if rows is None:
        return None
    extras = {}
    for row in rows:
        package = _dnf5_package(row)
        if package is None:
            return None
        extras.setdefault((package[0], package[1]), set()).add(package[2])
    return extras


def parse_obsoletes_dnf5(text):
    """dnf5's `list --obsoletes --json`: the set of the obsoleting packages
    it lists, each (name, arch, evr), a field it does not carry None
    (dnf5's check-upgrade never shows one); empty when it lists none, None
    when it does not read."""
    rows = _json_list(text, "obsoleting_packages")
    if rows is None or not all(isinstance(row, dict) for row in rows):
        return None
    return frozenset(
        tuple(
            row.get(k) if isinstance(row.get(k), str) else None
            for k in ("name", "arch", "evr")
        )
        for row in rows
    )


def _split_nevra(nevra):
    """(name, arch) of `name-[epoch:]version-release.arch`, None when it does
    not read."""
    split = _split_name_arch(nevra)
    if split is None:
        return None
    parts = split[0].rsplit("-", 2)
    if len(parts) != 3 or not all(parts):
        return None
    return parts[0], split[1]


def _severity(value):
    if not isinstance(value, str) or value.strip().lower() in _NO_SEVERITY:
        return None
    return _scrub(value.strip(), NAME_MAX)


def _advisory_type(value):
    if not isinstance(value, str):
        return None
    lowered = value.lower()
    return lowered if lowered in ADVISORY_TYPES else _scrub(value, NAME_MAX)


def parse_updateinfo(text):
    """dnf 4's `updateinfo list --updates`: [((name, arch), advisory)], an
    advisory {id, type, severity}; None when a line does not read. Its
    second column is `bugfix`, `enhancement`, `newpackage` or
    `<severity>/Sec.`."""
    out = []
    for line in text.splitlines():
        if not line.strip():
            continue
        words = line.split()
        if len(words) != 3:
            return None
        ident, label, nevra = words
        package = _split_nevra(nevra)
        if package is None:
            return None
        if label in _DNF4_LABELS:
            kind, severity = label, None
        elif label.endswith("/Sec."):
            kind, severity = "security", _severity(label[: -len("/Sec.")])
        else:
            kind, severity = _advisory_type(label), None
        out.append((package, {"id": _scrub(ident), "type": kind, "severity": severity}))
    return out


def parse_advisories_dnf5(text):
    """dnf5's `advisory list --json --updates`, as parse_updateinfo."""
    try:
        rows = json.loads(text)
    except ValueError:
        return None
    if not isinstance(rows, list):
        return None
    out = []
    for row in rows:
        if not isinstance(row, dict):
            return None
        ident, nevra = row.get("name"), row.get("nevra")
        if not isinstance(ident, str) or not ident or not isinstance(nevra, str):
            return None
        package = _split_nevra(nevra)
        if package is None:
            return None
        advisory = {
            "id": _scrub(ident),
            "type": _advisory_type(row.get("type")),
            "severity": _severity(row.get("severity")),
        }
        out.append((package, advisory))
    return out


def _severity_rank(severity):
    """fit_budget's order: Critical, Important, Moderate (or Medium), Low,
    whatever the case."""
    if not isinstance(severity, str):
        return 0
    return SEVERITY_RANK.get(severity.lower(), 0)


def _by_package(advisories):
    """{(name, arch): [advisory]}, each id once, the most severe first, then
    the lowest id."""
    table = {}
    for package, advisory in advisories:
        known = table.setdefault(package, {})
        ident = advisory["id"]
        if ident not in known or _severity_rank(advisory["severity"]) > (
            _severity_rank(known[ident]["severity"])
        ):
            known[ident] = advisory
    return {
        package: sorted(
            known.values(),
            key=lambda a: (-_severity_rank(a["severity"]), str(a["id"])),
        )
        for package, known in table.items()
    }


def _spec_forms(name, arch, evr):
    """The spellings dnf matches a package spec against (E34): name,
    name.arch, name-[epoch:]version, name-[epoch:]version-release and the
    full nevra, each with and without its epoch, an absent one spelled `0:`
    (hawkey reads `foo-0:*` as matching every epoch 0 package)."""
    epoch, colon, rest = evr.partition(":")
    if not colon:
        epoch, rest = "", evr
    version = rest.rsplit("-", 1)[0]
    forms = {name, f"{name}.{arch}"}
    prefixes = ["", f"{epoch or '0'}:"]
    for prefix in prefixes:
        forms.add(f"{name}-{prefix}{version}")
        forms.add(f"{name}-{prefix}{rest}")
        forms.add(f"{name}-{prefix}{rest}.{arch}")
    return forms


def withheld_by(name, arch, evr, key, exclusions):
    """`exclude` or `versionlock` when exactly that kind of step 1's rows
    matches the package (a main exclude, the repository's own, a lock),
    else `unknown` (none, or both)."""
    forms = _spec_forms(name, arch, evr)
    kinds = set()
    for kind, pattern_key, pattern in exclusions or ():
        if kind == "exclude" and pattern_key not in ("", key):
            continue
        if any(fnmatch.fnmatchcase(form, pattern) for form in forms):
            kinds.add(kind)
    return kinds.pop() if len(kinds) == 1 else "unknown"


def _matches_exclusion(name, arch, evrs, exclusions):
    """True when any of step 1's patterns (any repository's) matches the
    package at one of its installed versions."""
    for _kind, _key, pattern in exclusions:
        for evr in evrs:
            if any(
                fnmatch.fnmatchcase(form, pattern)
                for form in _spec_forms(name, arch, evr)
            ):
                return True
    return False


def _newest_installed(versions):
    """The release installed last (its install time, ties the larger
    string): what dnf upgrades from."""
    return max(versions, key=lambda v: (v[1], v[0]))[0]


def _dnf_evr(evr):
    """An installed evr as dnf spells it. rpm's query prints `0:` for a
    package whose Epoch tag is 0, which libsolv (every read step 2 compares
    it with) leaves out; rpm orders the two alike. Step 1 keeps rpm's
    spelling."""
    return evr[2:] if evr.startswith("0:") else evr


def _installed(packages):
    """{(name, arch): [(evr, installtime)]} of rpm -qa, gpg-pubkey left
    out, each evr as dnf spells it."""
    table = {}
    for name, arch, evr, installtime in packages:
        if name == GPG_PUBKEY:
            continue
        table.setdefault((name, arch), []).append((_dnf_evr(evr), installtime))
    return table


def _advisory_list(table, package):
    """A row's advisories and whether the cap cut them; (None, False) when
    the advisory read failed."""
    if table is None:
        return None, False
    found = table.get(package, [])
    return found[:MAX_ADVISORIES], len(found) > MAX_ADVISORIES


def _upgrade_rows(rows, installed, keys, advisories, exclusions=None):
    """Sorted rows of a check-update read, and whether a row's advisories
    were cut. exclusions: the excluded kind's rows, each with withheld_by."""
    out = []
    cut = False
    for name, arch, evr, repo in sorted(set(rows)):
        versions = installed.get((name, arch))
        listed, row_cut = _advisory_list(advisories, (name, arch))
        cut = cut or row_cut
        row = {
            "name": _scrub(name),
            "arch": _scrub(arch, NAME_MAX),
            "from": _scrub(_newest_installed(versions)) if versions else None,
            "to": _scrub(evr),
            "key": keys.get(repo),
            "advisories": listed,
        }
        if exclusions is not None:
            row["withheld_by"] = withheld_by(
                name, arch, evr, keys.get(repo) or "", exclusions
            )
        out.append(row)
    return out, cut


class _Pending:
    """Step 2's sections, without their hash; None each when unread."""

    def __init__(self, upgrade=None, policy=None):
        self.upgrade = upgrade
        self.policy = policy


def _dnf4_plugin_dirs(config):
    """The directories dnf 4 globs for plugin modules: dnf.conf's pluginpath,
    else the dnf-plugins beside the one python3 site-packages holding dnf.
    None when the agent cannot tell (dnf.conf unread, a relative directory or
    one holding a variable, a pluginpath dnf would add to, no python or
    several holding dnf, /usr/lib unlistable)."""
    if not config.readable:
        return None
    main = config.main
    if any(k != "pluginpath" and k.rstrip("+-") == "pluginpath" for k in main):
        return None
    if "pluginpath" in main:
        dirs = _patterns(main["pluginpath"])
        if any(not d.startswith("/") or "$" in d for d in dirs):
            return None
        return dirs
    try:
        names = os.listdir(_path(DNF4_PYTHON_LIB))
    except OSError:
        return None
    found = [
        name
        for name in sorted(names)
        if name.startswith("python3")
        and not _absent(_path(f"{DNF4_PYTHON_LIB}/{name}/site-packages/dnf/const.py"))
    ]
    if len(found) != 1:
        return None
    return [f"{DNF4_PYTHON_LIB}/{found[0]}/site-packages/dnf-plugins"]


def _versionlock_plugin_dnf4(config):
    """True when dnf 4 would find a module `--disableplugin=versionlock`
    matches: for a disable pattern no module of its pluginpath matches, dnf
    writes "No matches found for the following disable plugin patterns" on
    stderr (plugin.py _get_plugins_files), which reads as an incomplete
    section. Keyed on what dnf keys it on, the module file, never the
    plugin's configuration. True when unknown: the option then costs at
    most that line."""
    dirs = _dnf4_plugin_dirs(config)
    if dirs is None:
        return True
    return any(
        not _absent(_path(f"{d.rstrip('/')}/{VERSIONLOCK_MODULE}")) for d in dirs
    )


def _step2_argvs(version, cache_dir, versionlock_plugin=True):
    """{read: argv} of step 2's commands; `*_lifted` under excludes and the
    lock lifted (dnf 4's lock only when its plugin is there to disable)."""
    if version == 5:
        base = [f"--setopt=cachedir={cache_dir}"]
        return {
            "upgrade": _dnf(5, *base, "check-upgrade", "--json"),
            "obsoletes": _dnf(5, *base, "list", "--obsoletes", "--json"),
            "advisories": _dnf(5, *base, "advisory", "list", "--json", "--updates"),
            "extras": _dnf(5, *base, "list", "--extras", "--json"),
            "upgrade_lifted": _dnf(5, *base, LIFT_DNF5, "check-upgrade", "--json"),
            "advisories_lifted": _dnf(
                5, *base, LIFT_DNF5, "advisory", "list", "--json", "--updates"
            ),
            "obsoletes_lifted": _dnf(
                5, *base, LIFT_DNF5, "list", "--obsoletes", "--json"
            ),
        }
    lift = LIFT_DNF4 if versionlock_plugin else LIFT_DNF4[:1]
    return {
        "upgrade": _dnf(4, NO_KERNEL_CHECK, "check-update"),
        "advisories": _dnf(4, "updateinfo", "list", "--updates"),
        "extras": _dnf(4, "list", "--extras"),
        "upgrade_lifted": _dnf(4, NO_KERNEL_CHECK, "check-update", *lift),
        "advisories_lifted": _dnf(4, "updateinfo", "list", "--updates", *lift),
    }


def _read_upgrades(reader, version, argv, label):
    """(rows, obsoleting, stderr) of a check-update read; rows None when it
    failed. Exit 100 is dnf's "updates exist": read only when it lists an
    upgrade row or an obsoleting line, else failed, never "nothing to
    upgrade" (dnf5 answers 0 on 5.4; an older one may answer 100)."""
    answer = _run_step2(reader, argv, label, (0, 100))
    if answer.stdout is None:
        return None, frozenset(), False
    if version == 5:
        rows, obsoleting = parse_check_upgrade(answer.stdout), frozenset()
    else:
        parsed = parse_check_update(answer.stdout)
        rows, obsoleting = parsed if parsed is not None else (None, frozenset())
    if rows is not None and answer.status == 100 and not rows and not obsoleting:
        _parsed(label, None, "exit status 100 with no upgrade read")
        return None, frozenset(), answer.stderr
    _parsed(label, rows)
    return rows, obsoleting, answer.stderr


def _read_obsoletes(reader, argv, label):
    """(obsoleting packages, stderr) of dnf5's list --obsoletes; None when
    it failed or does not read."""
    answer = _run_step2(reader, argv, label)
    if answer.stdout is None:
        return None, False
    found = parse_obsoletes_dnf5(answer.stdout)
    _parsed(label, found)
    return found, answer.stderr


def _read_advisories(reader, version, argv, label):
    """({(name, arch): [advisory]}, stderr); None when the read failed."""
    answer = _run_step2(reader, argv, label)
    if answer.stdout is None:
        return None, False
    parse = parse_advisories_dnf5 if version == 5 else parse_updateinfo
    parsed = parse(answer.stdout)
    _parsed(label, parsed)
    if parsed is None:
        return None, answer.stderr
    return _by_package(parsed), answer.stderr


def _parsed(label, parsed, detail="output not understood"):
    """After a step 2 command answered: its failure forgotten when its output
    parsed (parsed not None), else logged (detail) once at error, then at
    debug while it repeats."""
    if parsed is not None:
        _pending_failures.pop(label, None)
        return
    message = f"dnf_state: {label} not read: {detail}"
    repeated = _pending_failures.get(label) == message
    _pending_failures[label] = message
    log(message, "debug" if repeated else "error")


# The failure register's key for read_pending as a whole (no command's label).
PENDING_BOUNDARY = "pending sections"


def _read_pending_isolated(reader, version, state):
    """read_pending as a boundary (p3 outside-voice#4): any exception out of
    it (a command worker that cannot start, a RecursionError in a JSON
    parse, a bug) makes both sections null and step 1 ships as read. Logged
    at error once (a bug stays seen), then at debug while it repeats (apt's
    _run_pending rule)."""
    try:
        pending = read_pending(reader, version, state)
    except Exception as e:
        message = (
            "dnf_state: pending sections not read: "
            f"{type(e).__name__}: {log_safe(str(e))}"
        )
        repeated = _pending_failures.get(PENDING_BOUNDARY) == message
        _pending_failures[PENDING_BOUNDARY] = message
        log(message, "debug" if repeated else "error")
        return _Pending()
    _pending_failures.pop(PENDING_BOUNDARY, None)
    return pending


def read_pending(reader, version, state):
    """Step 2's sections (_Pending), inside the consistent read. The lifted
    reads run only when the exclusions over every repository list a pattern
    (E4; None unknown, [] none, R3): never step 1's `excluded`, which the
    64-repository cut of the payload bounds (an exclude only past the cut
    would read as nothing withheld). Each read failing nulls its own part
    (E38); step 1 is never touched."""
    if state.packages is None:
        installed = None
    else:
        installed = _installed(state.packages)
    keys = {r.id: repository_key(r.id, r.source or "") for r in state.repos}
    exclusions = _exclusion_rows(state.config, state.repos, keys, version, state.locked)
    if exclusions is not None and _includes_set(state.config, state.repos, version):
        # A lifted read lifts the include lists too, and would read a package
        # kept out of a repository by choice as withheld: unknown (step 1's
        # `excluded` keeps reading the excludes alone).
        exclusions = None
    argvs = _step2_argvs(
        version,
        state.config.cache_dir(version),
        version == 5 or _versionlock_plugin_dnf4(state.config),
    )
    # Step 1's listing: a repository dnf skipped is one whose packages no
    # step 2 read sees.
    loaded = (
        all(r.loaded for r in state.repos)
        and not state.unknown_stderr
        and not state.unread_files
    )

    rows, obsoleting, noisy = _read_upgrades(
        reader, version, argvs["upgrade"], "upgrade"
    )
    complete = loaded and not obsoleting and not noisy
    # What obsoletes an installed package in the plain read (dnf 4: the
    # Obsoleting block's lines; dnf5: list --obsoletes), None unknown.
    obsoleters = obsoleting
    if version == 5 and rows is not None:
        obsoleters, noisy = _read_obsoletes(reader, argvs["obsoletes"], "obsoletes")
        if noisy:
            # A line on stderr: what obsoletes is unknown, for complete and
            # for the withheld comparison alike.
            obsoleters = None
        complete = complete and obsoleters == frozenset()
    advisories = None
    if rows is not None:
        advisories, noisy = _read_advisories(
            reader, version, argvs["advisories"], "advisories"
        )
        complete = complete and not noisy
    # R5: an installed version reads as the candidate only after a complete
    # plain read (the lifted reads below change nothing it offers).
    plain_complete = rows is not None and complete

    extras_answer = _run_step2(
        reader,
        argvs["extras"],
        "extras",
        quiet=None if version == 5 else (1, _NO_MATCH),
    )
    extras = None
    if extras_answer.stdout is not None:
        parse = parse_extras_dnf5 if version == 5 else parse_extras_dnf4
        extras = parse(extras_answer.stdout)
        _parsed("extras", extras)

    upgrade = None
    if rows is not None and installed is not None:
        install, cut = _upgrade_rows(rows, installed, keys, advisories)
        withheld = [] if exclusions == [] else None
        withheld_cut = False
        withheld_obsoleter = False
        if exclusions:
            lifted, lifted_obsoleting, noisy = _read_upgrades(
                reader, version, argvs["upgrade_lifted"], "upgrade_lifted"
            )
            if lifted is not None:
                complete = complete and not noisy
                lifted_advisories, noisy = _read_advisories(
                    reader, version, argvs["advisories_lifted"], "advisories_lifted"
                )
                complete = complete and not noisy
                plain = set(rows)
                withheld, withheld_cut = _upgrade_rows(
                    [r for r in lifted if r not in plain],
                    installed,
                    keys,
                    lifted_advisories,
                    exclusions,
                )
                cut = cut or withheld_cut
                if version == 5:
                    lifted_obsoleting, noisy = _read_obsoletes(
                        reader, argvs["obsoletes_lifted"], "obsoletes_lifted"
                    )
                    if noisy:
                        lifted_obsoleting = None
                    # Failed or written on stderr: an install no row shows
                    # may be missed (E20), and the withheld set is unknown.
                    complete = complete and lifted_obsoleting is not None
                withheld_obsoleter = (
                    obsoleters is None
                    or lifted_obsoleting is None
                    or bool(lifted_obsoleting - obsoleters)
                )
        install, install_cut = install[:MAX_UPGRADE], len(install) > MAX_UPGRADE
        excluded_cut = False
        if withheld is not None:
            # An obsoleting package only the lifted read lists is withheld
            # and no row shows it: excluded is a lower bound (E19).
            excluded_cut = len(withheld) > MAX_UPGRADE or withheld_obsoleter
            withheld = withheld[:MAX_UPGRADE]
        upgrade = {
            "complete": complete,
            "install": install,
            "excluded": withheld,
            "truncated": {
                "install": install_cut,
                "excluded": excluded_cut,
                "advisories": cut,
            },
        }

    policy = None
    if installed is not None:
        policy = _policy(
            installed,
            rows if upgrade is not None else None,
            plain_complete,
            extras,
            extras_answer.stderr,
            loaded,
            exclusions,
        )
    return _Pending(upgrade, policy)


def _policy(installed, rows, plain_complete, extras, noisy, loaded, exclusions):
    """The policy section: one row per installed (name, arch), its candidate
    by R5 (rows None: the upgrade section unread, every candidate null),
    no_repository only when the section is complete (E19)."""
    # The extras read whole (an answer, nothing on stderr): only then does a
    # package it does not list have a repository offering its release.
    extras_whole = extras is not None and not noisy
    complete = extras_whole and loaded
    targets = {}
    for name, arch, evr, _repo in rows or ():
        targets.setdefault((name, arch), []).append(evr)
    out = []
    for (name, arch), versions in sorted(installed.items()):
        newest = _newest_installed(versions)
        evrs = sorted({evr for evr, _time in versions})
        listed = (extras or {}).get((name, arch), set())
        # A package an exclude or the lock hides may read as extra (dnf5
        # lists a locked one): unknown, never "no repository".
        unknown = bool(listed) and (
            exclusions is None or _matches_exclusion(name, arch, evrs, exclusions)
        )
        if rows is None:
            candidate = None
        elif (name, arch) in targets:
            candidate = max(targets[(name, arch)])
        elif plain_complete and extras_whole and newest not in listed:
            candidate = newest
        else:
            candidate = None
        if unknown:
            candidate = None
        row = {
            "name": _scrub(name),
            "arch": _scrub(arch, NAME_MAX),
            "installed": _scrub(newest),
            "candidate": _scrub(candidate),
            "versions": [],
        }
        if len(evrs) > 1:
            row["installed_all"] = [_scrub(evr) for evr in evrs]
        if complete:
            row["no_repository"] = (
                None if unknown else all(evr in listed for evr in evrs)
            )
        out.append(row)
    return {
        "complete": complete,
        "rows": out[:MAX_POLICY],
        "truncated": len(out) > MAX_POLICY,
    }


# --- The read -----------------------------------------------------------------


class _State:
    def __init__(self):
        self.repos = []
        self.unknown_stderr = False
        self.config = None
        self.packages = None
        # The clock just before that rpm -qa ran (step 3 judges dnf5's Error
        # transactions against it, F3).
        self.packages_at = None
        self.owners = {}
        self.release = (None, None, None)
        self.container = None
        self.kernel_release = None
        self.kernel_owner = None
        # dnf 4 left out a repository file it could not read.
        self.unread_files = False
        # Step 2's sections, read between the same snapshots (DNF.5).
        self.pending = None
        # The version lock's names (None unknown), read between the same
        # snapshots: never again after the repository checks.
        self.locked = None


def _read_once(reader, version, osr, config):
    state = _State()
    if version == 5:
        state.repos, state.unknown_stderr = read_dnf5_listing(
            reader, config.cache_dir(5)
        )
        state.config = config
    else:
        state.repos, state.unknown_stderr, listed = read_dnf4_listing(reader)
        state.config = _config_dnf4({r.id: r.file for r in state.repos})
        if listed and _dnf4_cache_dir(state.config.main) is None:
            state.config.main["cachedir"] = listed
        state.unread_files = _unread_repo_files(state.config)
    state.locked = _versionlock(version)
    state.packages_at = _now()
    stdout = reader.optional(["rpm", "-qa", "--qf", RPM_QA_QF])
    state.packages = None if stdout is None else parse_rpm_qa(stdout)
    state.owners = _release_packages(reader, [r.file for r in _shown(state.repos)])
    # The running kernel's owner, between the same two snapshots as the
    # installed packages it is compared with.
    state.container = apt_state._container()
    if not state.container:
        state.kernel_release = apt_state._running_release()
        state.kernel_owner = _owner(
            reader, f"{MODULES_DIR}/{state.kernel_release}/vmlinuz"
        )
    if version != 5 or osr.get("ID", "").lower() == "amzn":
        state.release = _system_release(reader)
    return state


def _unread_repo_files(config):
    """True when dnf 4's reposdir holds a .repo file the agent's user cannot
    read: dnf 4, run as that user, leaves it out without a word (measured on
    4.7 and 4.14: a 0600 file, exit 0, nothing on stderr), so the listing may
    lack repositories that root's dnf reads (dnf5 fails the read instead).
    A directory that cannot be listed counts too."""
    for directory in _reposdirs(config.main, 4):
        try:
            names = os.listdir(_path(directory))
        except FileNotFoundError:
            continue
        except OSError:
            return True
        for name in names:
            if name.endswith(".repo") and not os.access(
                _path(os.path.join(directory, name)), os.R_OK
            ):
                return True
    return False


def _shown(repos):
    """The repositories the payload carries: the first MAX_REPOSITORIES by
    id."""
    return sorted(repos, key=lambda r: r.id)[:MAX_REPOSITORIES]


def _consistent_read(reader, version, osr, pending=False):
    """The read, dnf's configuration included, between two snapshots of the
    rpm database, dnf's cache and its configuration files; one retry, then
    busy. The directories watched are the ones the configuration read
    between the snapshots names: dnf5's are known once its main dump
    answered (the defaults are watched first, a dump naming others costs one
    dump and no retry), and so is a dnf 4 cache only the listing names (the
    read is done once more, #425). pending: step 2 runs after step 1 and before a third
    snapshot; a move during step 2 retries, and when the retry fails the
    first attempt's step 1 ships with step 2's sections null (E38): step 1
    is never lost to step 2."""
    if version == 5:
        main = DNF5_DEFAULT_MAIN
    else:
        main = (_ini(DNF4_CONF) or {}).get("main", {})
    guessed = version == 5 or _dnf4_cache_dir(main) is None
    moves = 0
    fallback = None
    while True:
        try:
            watched = _watched(version, main)
            before = _snapshot(*watched, locks=True)
            config = None
            if version == 5:
                main = _main_dnf5(reader)
                if _watched(5, main) != watched and guessed:
                    guessed = False
                    continue
                config = _config_dnf5(reader, main)
            state = _read_once(reader, version, osr, config)
        except (DnfStateError, DnfUnavailable):
            # A retry a step 2 move caused that fails, the dnf5 main dump
            # naming no absolute cache included: the first step 1 ships.
            if fallback is not None:
                return fallback
            raise
        main = state.config.main
        if guessed and _watched(version, main) != watched:
            guessed = False
            continue
        guessed = False
        middle = _snapshot(*watched, locks=True)
        if middle == before and _watched(version, main) == watched:
            if not pending:
                return state
            state.pending = _read_pending_isolated(reader, version, state)
            if _snapshot(*watched, locks=True) == middle:
                return state
            state.pending = _Pending()
            fallback = state
        moves += 1
        if moves == 2:
            if fallback is not None:
                return fallback
            raise DnfStateError("busy")


def _releasever(config, state):
    """A variable's, an empty one included (dnf then detects nothing: its
    conf.releasever is the variable), else the system-release package's."""
    value = config.variables.get("releasever")
    return state.release[2] if value is None else value


def naming(version):
    """What every dnf message carries beside its body (E26)."""
    return {"manager": MANAGER, "dnf_version": version}


def _read_events(events, reader, state):
    """(package_events, truncated) of step 3's reader."""
    # Lazy: dnf_events imports this module.
    from fivenines_agent.dnf_events import Installed

    step3 = _Reader(budget=EVENTS_BUDGET, home=reader.home)
    return events.read(
        _now(),
        lambda argv: step3.run(argv, events=True),
        Installed(state.packages, state.packages_at),
        state.config.main,
        # dnf.conf there but not read: where dnf 4 logs is unknown.
        state.config.readable or _absent(_path(DNF4_CONF)),
    )


def collect(
    checks,
    version,
    run_checks=None,
    check_budget=CHECK_RUN_BUDGET,
    pending=False,
    events=None,
):
    """One read: the full payload or {status: error, reason}, each naming its
    manager (E26); {status: unavailable, manager} for a dnf5 whose listing
    takes no --json. dnf5 runs with a private home for its user state, removed
    after the read. pending: step 2's `upgrade` and `policy` too (the
    server's `dnf_pending`, G1); without it neither key is sent. events:
    step 3's reader (dnf_events, under the server's `dnf_events`, G2):
    `package_events` and its `truncated` flag; without it neither key is
    sent and the history is not read."""
    if version != 5:
        return _collect(
            _Reader(), checks, version, run_checks, check_budget, pending, events
        )
    try:
        private = tempfile.TemporaryDirectory(
            prefix="fivenines-dnf5-", ignore_cleanup_errors=True
        )
    except OSError:
        # No private home (a full or read-only temporary file system): an
        # agent-side failure, posted like any other.
        return {"status": "error", "reason": "command_failed", **naming(version)}
    with private as home:
        return _collect(
            _Reader(home=home),
            checks,
            version,
            run_checks,
            check_budget,
            pending,
            events,
        )


def _collect(
    reader, checks, version, run_checks, check_budget, pending=False, events=None
):
    named = naming(version)
    if run_checks is None:
        run_checks = apt_state.checks_enabled()
    osr = read_os_release()
    if osr is None:
        return {"status": "error", "reason": "command_failed", **named}
    try:
        if version == 5 and not dnf5_lists_json(reader):
            # A dnf5 whose listing has no JSON: read once a day as an rpm
            # system dnf cannot read.
            raise DnfUnavailable()
        # Every command before the checks (they may take CHECK_RUN_BUDGET,
        # past the read's own deadline), every age after them: the server
        # anchors an age at the payload's arrival. The boot time and the
        # timer's units first: step 2 may spend what is left of the read's
        # budget, and they are step 1's.
        boot = _boot_time(reader)
        units = _periodic_units(reader, version)
        state = _consistent_read(reader, version, osr, pending)
        identities = {}
        config = state.config
        cache_dir = config.cache_dir(version)
        releasever = _releasever(config, state)
        repos = _shown(state.repos)
    except DnfUnavailable:
        return {"status": "unavailable", "manager": MANAGER}
    except DnfStateError as e:
        return {"status": "error", "reason": e.reason, **named}

    if events is not None:
        # Step 3 after the consistent read and before the checks (R7), with
        # its own budget and command slot: a failure is `package_events`
        # null, never the read's error. dnf5's Error transactions are judged
        # against step 1's rpm -qa (step 2 reads that one too).
        package_events, events_cut = _read_events(events, reader, state)

    if run_checks:
        heads = [
            {
                "key": repository_key(r.id, r.source or ""),
                "client_certificate": _client_certificate(config, r),
            }
            for r in repos
        ]
        targets = check_targets(repos, heads, config, cache_dir)
        if checks.due(targets):
            checks.run(targets, check_budget)

    now = _now()
    rows = [
        _repository_row(r, config, state.owners, releasever, now, identities)
        for r in repos
    ]
    keys = {r.id: row["key"] for r, row in zip(repos, rows)}
    repo_errors, errors_truncated = _repo_errors(
        version, repos, keys, cache_dir, now, identities
    )
    excluded, excluded_truncated = _excluded(config, repos, keys, version, state.locked)
    reboot, reboot_truncated = _reboot(state, boot, now, identities)
    periodic = _periodic(units, config, boot, now, identities)

    if run_checks:
        for row in rows:
            row["check"] = checks.results.get(row["key"])
        checks_block = {
            "enabled": True,
            "run_id": checks.run_id,
            "age_s": (
                None
                if checks.ran_at is None
                else max(0, int(time.monotonic() - checks.ran_at))
            ),
        }
    else:
        checks.clear()
        checks_block = {"enabled": False, "run_id": None, "age_s": None}

    payload = {
        "status": "ok",
        **named,
        "os": {
            "id": _scrub(osr.get("ID") or None, NAME_MAX),
            "version_id": _scrub(osr.get("VERSION_ID") or None, NAME_MAX),
        },
        "basearch": _basearch(config, version),
        "repositories": rows,
        "checks": checks_block,
        "repo_errors": repo_errors,
        "periodic": periodic,
        "excluded": excluded,
        "reboot": reboot,
        "tz": apt_state._timezone(),
    }
    subscription = _subscription(osr)
    if subscription is not _ABSENT:
        payload["subscription"] = subscription
    if osr.get("ID", "").lower() == "amzn" and _major(osr.get("VERSION_ID")) == 2023:
        payload["release"] = {
            "installed": _scrub(state.release[1], NAME_MAX),
            "releasever": _scrub(releasever, NAME_MAX),
        }
    # repo_errors and excluded cover the repositories shown only: when the
    # repository list was cut, or dnf 4 left a file it could not read out of
    # it, so are they (write rows, prune nothing).
    # A stderr line the agent does not know may be dnf skipping a file it
    # could not parse: the list may be short.
    repositories_cut = (
        len(state.repos) > MAX_REPOSITORIES
        or state.unread_files
        or state.unknown_stderr
    )
    payload["truncated"] = {
        "repositories": repositories_cut,
        "repo_errors": errors_truncated
        or (repositories_cut and repo_errors is not None),
        "excluded": excluded_truncated or (repositories_cut and excluded is not None),
        "reboot_pkgs": reboot_truncated,
    }
    if pending:
        payload["upgrade"] = state.pending.upgrade
        payload["policy"] = state.pending.policy
    if events is not None:
        # Outside fit_budget: the events keep their own 1,500,000 bytes.
        payload["truncated"]["package_events"] = events_cut
        payload["package_events"] = package_events
    payload = fit_budget(payload)
    if pending:
        # Each section with its own hash (apt's rule): the payload hash
        # covers it by that hash only.
        for name in apt_state.SECTIONS:
            payload[name] = apt_state._with_hash(payload[name])
    digest = apt_state.payload_hash(payload, identities)
    return {"hash": digest, **payload}
