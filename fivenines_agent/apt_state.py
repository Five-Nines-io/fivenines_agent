"""APT package state, steps 1 and 2 (agent #347 and #350, epic
fivenines_server#2705).

What the host's apt says about its repositories, its holds and its reboot,
read as the unprivileged agent user: never root, never sudo, never `apt-get
update`, never a write under /etc or /var. The design is the server repo's
docs/designs/apt-package-state.md (Agent section, Probe Results, Amendment A1
and its Eng Review, which override earlier text).

SERVER-DRIVEN and off the collection loop: `AptStateWorker` is its own daemon
thread, started by the agent, that does nothing until /collect's config
carries the top-level `apt` key (any truthy value; it is never splatted).
Then it reads the state hourly and POSTs it to /apt_state with its own hash:
when the hash equals the top-level `apt_state_hash` the server returns in the
config, it posts {hash, unchanged: true} instead. A host without apt-get
posts {status: "unavailable"} once a day. A read that fails posts
{status: "error", reason}, and the server writes nothing from it.

The payload never carries a URL, a credential, a file name or a raw journal
line: a repository is its host plus the sha256 of its URI with the scheme,
userinfo and query stripped (`repository_identity`), and its suite, sent as it
is written when it is a word, a path we know or a folder made of plain words,
and as a mark otherwise (`suite_label`). Every list is capped and a cut list is
named in `truncated`. Ages, never timestamps: the agent's clock is only ever
used to measure an age, and the hash covers the identities the ages are measured
from (file mtimes, journal timestamps), never the ages, so an unchanged ping
never hides a new event.

Step 2 (#350) adds what is pending: `upgrade`, from one `apt-get -s
dist-upgrade` (a simulation, with locking off even as root), its Inst rows, the packages
apt keeps back and the phased upgrades it defers; and `policy`, from one
`apt-cache policy` of every name an Inst row carries then every installed
package, each package's installed version, candidate and the repository
keys whose index lists each version (apt names a source by its index
target's Description, which `apt-get indextargets` prints too). Both run
inside the same consistent read, worker and budget as step 1. Each section
carries its own hash; a section the server already stores (the config's
top-level apt_policy_hash / apt_upgrade_hash) is sent {hash, unchanged:
true}, and the payload's hash covers a section by its hash alone.

Every 6 hours the agent also checks its own repositories (Amendment A1): a
conditional GET of each suite's InRelease with If-Modified-Since = the local
file's mtime, through apt's own proxy, at most 64 suites, 10 s each, skipping
what apt reaches with a credential or no network. `APT_REPOSITORY_CHECKS=off`
in the agent's environment (its .env) turns the checks off.

The contract is tests/fixtures/apt_state_contract_payload.json.
"""

import hashlib
import ipaddress
import json
import os
import re
import shlex
import shutil
import stat
import subprocess
import time
import unicodedata
import uuid
from datetime import datetime, timezone
from email.utils import formatdate, parsedate_to_datetime
from threading import Event, Lock, Thread
from urllib.parse import urljoin, urlsplit

from fivenines_agent import dpkg_events, journal_policy
from fivenines_agent.bounded import WorkerTimeout, call_bounded
from fivenines_agent.cli import VERSION
from fivenines_agent.debug import log
from fivenines_agent.env import config_dir
from fivenines_agent.packages import _DPKG_STATUS_ABSENT
from fivenines_agent.scrub import log_safe, scrub_str
from fivenines_agent.signal_flag import SignalFlag
from fivenines_agent.subprocess_utils import get_clean_env

# --- Schedule -----------------------------------------------------------------

# One full read per hour; the server's unchanged ping refreshes received_at.
RUN_INTERVAL = 3600
# After a failed POST, try again sooner than the hour.
RETRY_INTERVAL = 600
# A host without apt-get says so once a day.
UNAVAILABLE_INTERVAL = 86400
# Repository checks run every 6 hours (Amendment A1).
CHECK_INTERVAL = 6 * 3600
# While a read's dpkg events were cut at their cap, the rest follows sooner.
DRAIN_INTERVAL = 600

# --- Bounds -------------------------------------------------------------------

# Per command, and for the whole read (lock wait included): the worker is off
# the collection loop, but a wedged dpkg or apt must still end the read.
COMMAND_TIMEOUT = 60
# Past its timeout, a command that has not returned (subprocess.run waits for
# a killed child, and one in uninterruptible I/O never exits) is abandoned on
# its thread; no further command starts while it still runs.
COMMAND_GRACE = 2
READ_BUDGET = 240
# How long a read waits once for a dpkg or apt lock to be released.
LOCK_WAIT = 30

MAX_SUITES = 64
MAX_TARGETS_WITHOUT_INDEX = 64
MAX_HELD = 500
MAX_REBOOT_PKGS = 64
MAX_JOURNAL_ERRORS = 50
MAX_COMPONENTS = 32
# Every string the payload carries.
FIELD_MAX = 256
# A dist (the suite as written in sources) or a component name.
NAME_MAX = 64

# A release file's header fits in its first lines; its checksum lists are read
# whole (Ubuntu's InRelease is ~250 KB) only when a target has no index.
RELEASE_HEADER_BYTES = 64 * 1024
# A checksum list entry's size: far past any real file, short enough for int().
SIZE_MAX_DIGITS = 20
RELEASE_FILE_MAX_BYTES = 16 * 1024 * 1024
REBOOT_PKGS_MAX_BYTES = 64 * 1024
PROC_LOCKS_MAX_BYTES = 4 * 1024 * 1024
# /run/systemd/container, /etc/timezone: one short word.
SMALL_FILE_MAX_BYTES = 256

# Repository checks: at most 64 suites a run, 10 s each, the whole run within
# 10 minutes, the remote Date read from the first 64 KB, 3 redirects at most.
MAX_CHECKS = MAX_SUITES
CHECK_TIMEOUT = 10
CHECK_RUN_BUDGET = 600
# --dry-run reads in the tick: a short check run and no lock wait.
DRY_RUN_CHECK_BUDGET = 20
# Past CHECK_TIMEOUT, a fetch that has not returned (a server trickling its
# headers or body one byte at a time defeats requests' per-read timeout) is
# abandoned on its thread; no further fetch starts while it still runs.
FETCH_GRACE = 2
# A check is not started with less of the run left than this: too short for
# a request, it would read as the repository's timeout.
CHECK_MIN_TIME = 1
CHECK_READ_BYTES = 64 * 1024
MAX_REDIRECTS = 3
# A remote Date later than the agent's clock plus this is refused, never sent.
FUTURE_DATE_TOLERANCE = 3600

# The PVE journal line (Probe Results 1): pveupdate logs it when its apt
# update fails, with apt's output discarded, so it says nothing more.
JOURNAL_WINDOW = "-48h"
JOURNAL_MAX_LINES = 500
PVE_UPDATE_BIN = "/usr/bin/pveupdate"
PVE_UNIT = "pve-daily-update.service"
PVE_MESSAGE = "update apt database failed"

# --- Host paths (through _path, so tests can root them elsewhere) -------------

REBOOT_REQUIRED = "/run/reboot-required"
REBOOT_REQUIRED_PKGS = "/run/reboot-required.pkgs"
LIVEPATCH_DIR = "/sys/kernel/livepatch"
LOCALTIME = "/etc/localtime"
TIMEZONE_FILE = "/etc/timezone"
# apt.systemd.daily hardcodes this path and touches it only when its
# `apt-get update` exits 0 (Probe Results 10).
UPDATE_STAMP = "/var/lib/apt/periodic/update-stamp"
# systemd sets a Persistent= timer's stamp mtime to its last trigger.
TIMER_STAMP = "/var/lib/systemd/timers/stamp-apt-daily.timer"
PROC_LOCKS = "/proc/locks"
CONTAINER_MARK = "/run/systemd/container"
DOCKER_MARK = "/.dockerenv"
PODMAN_MARK = "/run/.containerenv"
BOOT_KERNEL_PREFIX = "/boot/vmlinuz-"
# dpkg's log (step 3, dpkg_events); its rotated files sit beside it.
DPKG_LOG = "/var/log/dpkg.log"
SYSTEM_CA_BUNDLE = "/etc/ssl/certs/ca-certificates.crt"

_ROOT = "/"


def _path(path):
    """A host path, under _ROOT (tests point it at a temporary tree)."""
    if _ROOT == "/":
        return path
    return os.path.join(_ROOT, path.lstrip("/"))


# --- Small helpers ------------------------------------------------------------


class AptStateError(Exception):
    """A read that cannot be trusted: the payload is {status: error, reason}."""

    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


def _scrub(value, max_len=FIELD_MAX):
    if value is None:
        return None
    value = scrub_str(value, max_len)
    return value if value else None


def _now():
    return time.time()


def _age(mtime, now):
    """Whole seconds since mtime, never negative (a file dated ahead of the
    clock is 0 seconds old)."""
    return max(0, int(now - mtime))


def _stat(path):
    try:
        return os.stat(path)
    except OSError:
        return None


def _iso_date(value):
    """A release-file or HTTP date as ISO 8601 UTC, None if unreadable."""
    if not value:
        return None
    try:
        parsed = parsedate_to_datetime(value)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        parsed = parsed.astimezone(timezone.utc)
    except (TypeError, ValueError, IndexError, OverflowError):
        return None
    # A remote answer is untrusted: only a four-digit year reads back.
    if not 1970 <= parsed.year <= 9999:
        return None
    return parsed.strftime("%Y-%m-%dT%H:%M:%SZ")


def _epoch(iso):
    return (
        datetime.strptime(iso, "%Y-%m-%dT%H:%M:%SZ")
        .replace(tzinfo=timezone.utc)
        .timestamp()
    )


def apt_requested(config):
    """True when the server asked for the apt state (top-level `apt` key)."""
    return isinstance(config, dict) and bool(config.get("apt"))


def checks_enabled():
    """The local opt-out: APT_REPOSITORY_CHECKS=off (or 0/false/no)."""
    value = os.environ.get("APT_REPOSITORY_CHECKS", "")
    return value.strip().lower() not in ("0", "false", "off", "no")


def apt_available():
    return shutil.which("apt-get", path=get_clean_env().get("PATH")) is not None


# A command abandoned at its deadline and still running (see COMMAND_GRACE).
_stalled_command = None


class _Reader:
    """Runs the read's commands under one deadline: each command's timeout is
    what is left of it (at most COMMAND_TIMEOUT), and each runs on a bounded
    worker, so no command can hold the worker thread past it."""

    def __init__(self, budget=READ_BUDGET):
        self.deadline = time.monotonic() + budget

    def run(self, argv):
        global _stalled_command
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            raise AptStateError("timeout")
        if _stalled_command is not None and _stalled_command.is_alive():
            # Single flight: a command abandoned earlier still runs.
            raise AptStateError("timeout")
        _stalled_command = None
        timeout = min(COMMAND_TIMEOUT, remaining)
        try:
            result = call_bounded(
                lambda: subprocess.run(
                    argv,
                    capture_output=True,
                    timeout=timeout,
                    env=get_clean_env(),
                ),
                timeout + COMMAND_GRACE,
                name="apt-state-command",
            )
        except WorkerTimeout as e:
            _stalled_command = e.worker
            raise AptStateError("timeout")
        except subprocess.TimeoutExpired:
            raise AptStateError("timeout")
        except OSError:
            raise AptStateError("command_failed")
        return (
            result.returncode,
            result.stdout.decode("utf-8", "replace"),
            result.stderr.decode("utf-8", "replace"),
        )


def parse_records(text):
    """deb822 paragraphs (apt-get indextargets) as dicts; continuation lines
    are dropped, since no field this module reads has one."""
    records = []
    current = {}
    for line in text.splitlines():
        if not line.strip():
            if current:
                records.append(current)
                current = {}
            continue
        if line[0] in " \t":
            continue
        key, sep, value = line.partition(":")
        if sep:
            current[key.strip()] = value.strip()
    if current:
        records.append(current)
    return records


# --- apt configuration --------------------------------------------------------

_DIR_VARS = [
    "LISTS",
    "Dir::State::lists/d",
    "STATUS",
    "Dir::State::status/f",
    "SOURCELIST",
    "Dir::Etc::sourcelist/f",
    "SOURCEPARTS",
    "Dir::Etc::sourceparts/d",
    # The native architecture: apt names a package of it without a suffix.
    "ARCH",
    "APT::Architecture",
]


def _apt_dirs(reader):
    """{LISTS, STATUS, SOURCELIST, SOURCEPARTS, ARCH} as apt resolves them;
    the last three may be absent."""
    rc, out, _err = reader.run(["apt-config", "shell", *_DIR_VARS])
    if rc != 0:
        raise AptStateError("apt_failed")
    values = {}
    for line in out.splitlines():
        name, sep, raw = line.partition("=")
        if not sep:
            continue
        try:
            words = shlex.split(raw)
        except ValueError:
            continue
        if len(words) == 1:
            values[name] = words[0]
    if not values.get("LISTS") or not values.get("STATUS"):
        raise AptStateError("apt_failed")
    return values


def is_sources_path(path, dirs):
    """True when an unreadable file apt warned about is a sources file (or
    the sources directory), not an apt.conf.d file: those warn the same way."""
    sourcelist = dirs.get("SOURCELIST")
    sourceparts = dirs.get("SOURCEPARTS")
    if not sourcelist and not sourceparts:
        return True
    if sourcelist and path == sourcelist:
        return True
    if not sourceparts:
        return False
    base = sourceparts.rstrip("/")
    return path == base or path.startswith(base + "/")


_DUMP_LINE = re.compile(r'^(\S+) "(.*)";$')
_UNREADABLE = re.compile(r"^W: Unable to read (.+?) - ")


def _apt_settings(reader):
    """The proxy and periodic settings, keys lowercased (apt's keys are
    case-insensitive). Values are not escaped by apt-config dump. When apt
    could not read a configuration file (a root-only proxy file, typically),
    CONFIG_UNREADABLE is set: the proxy apt uses is then unknown."""
    rc, out, err = reader.run(
        ["apt-config", "dump", "Acquire::http", "Acquire::https", "APT::Periodic"]
    )
    if rc != 0:
        raise AptStateError("apt_failed")
    settings = {}
    for line in out.splitlines():
        match = _DUMP_LINE.match(line)
        if match:
            settings[match.group(1).lower()] = match.group(2)
    if any(_UNREADABLE.match(line) for line in err.splitlines()):
        settings[CONFIG_UNREADABLE] = "1"
    return settings


# A key apt-config never prints (no "::"): a configuration file was unreadable.
CONFIG_UNREADABLE = "config-unreadable"


_INTERVAL = re.compile(r"^(\d+)([smhd]?)$")
_UNIT_SECONDS = {"s": 1, "m": 60, "h": 3600, "d": 86400, "": 86400}


def parse_update_interval(raw):
    """(enabled, interval_s) for APT::Periodic::Update-Package-Lists, read as
    apt.systemd.daily reads it: unset or "0" is off, "always" runs on every
    trigger, else a number of days or of seconds/minutes/hours/days with its
    unit. (None, None) when apt.systemd.daily could not read it either."""
    if raw is None or raw.strip() == "" or raw.strip() == "0":
        return False, 0
    raw = raw.strip()
    if raw == "always":
        return True, 0
    match = _INTERVAL.fullmatch(raw)
    if not match:
        return None, None
    return True, int(match.group(1)) * _UNIT_SECONDS[match.group(2)]


# --- The repository key -------------------------------------------------------

_DEFAULT_PORTS = {"http": 80, "https": 443}
_HOSTLESS = ("file", "cdrom", "copy")
_CHECKABLE = ("http", "https")


class RepositoryIdentity:
    """What the payload may say about a repository, and how to check it.

    `key` is the sha256 of the repository URI with its scheme, userinfo,
    query and fragment stripped, the host lowercased, a non-default port kept,
    up to and including dists/<suite> (a flat repository: the directory
    holding its release file), no trailing slash:

        deb.debian.org/debian/dists/bookworm
        repo.example.com:8443/debian/dists/bookworm
        packages.example.net/flat

    For a scheme without a host (file:, cdrom:, copy:, mirror+file:) the host
    label is the scheme and the hashed string is the URI with its query
    stripped (mirror+file:/etc/apt/mirrors/debian.list/dists/bookworm).
    """

    def __init__(self, host, scheme, key_string, check_base, skip_detail):
        self.host = host
        self.scheme = scheme
        self.key_string = key_string
        self.key = hashlib.sha256(key_string.encode("utf-8")).hexdigest()
        # URL of the suite's directory (ends with "/"), None when not checked.
        self.check_base = check_base
        self.skip_detail = skip_detail


# How apt, dnf and yum fetch a repository, word for word: what stands before the
# first ":" of an address is not always a scheme. The server keeps the same ones
# (tests/fixtures/dnf_state/repository_labels.json, its copy), and the same signs.
SCHEMES = frozenset(
    "http https ftp file copy cdrom ssh rsh s3 mirror tor ar".split()
    + [
        f"{by}+{to}"
        for by in ("mirror", "tor", "ar", "tor+mirror")
        for to in ("http", "https", "ftp", "file", "copy")
    ]
)
# The signs a host's words take beside any script's letters, marks and digits: ours,
# then those an internationalized name takes (RFC 5892: CONTEXTJ, CONTEXTO and its
# exceptions).
_HOST_SIGNS = frozenset(
    "_-\u00b7\u0375\u05f3\u05f4\u06fd\u06fe\u0f0b\u200c\u200d\u30fb"
)
# A DNS name's word is never longer.
_HOST_WORD_MAX = 63
# Those of a suite and of a component.
_SUITE_SIGNS = frozenset("._+~/-")
# An "@" that begins no folder of a path (a COPR group's "/@group/" does).
_AT = re.compile(r"[^/]@")


def _word(text, signs):
    """Whether a text is made of letters, their marks, digits and these signs."""
    return all(c in signs or unicodedata.category(c)[0] in "LMN" for c in text)


def is_host(host):
    """Whether a host is made as one is: words between dots, or an IPv6 address."""
    if ":" in host:
        try:
            return "%" not in host and bool(ipaddress.IPv6Address(host))
        except ValueError:
            return False
    words = host.removesuffix(".").split(".")
    return all(0 < len(w) <= _HOST_WORD_MAX and _word(w, _HOST_SIGNS) for w in words)


def host_label(split):
    """The host of an address (its SplitResult), None when it has none we can read:
    made as no host is, or followed by an "@" or a wrong port, which say that the
    address was cut in the wrong place."""
    host = (split.hostname or "").lower()
    after = "".join((split.path, "?", split.query, "#", split.fragment))
    try:
        split.port
    except ValueError:
        return None
    if _AT.search(after) or ("/@" in after and "." not in host):
        return None
    return _scrub(host) if is_host(host) else None


def scheme_label(scheme):
    """A scheme we know, else None."""
    scheme = (scheme or "").lower()
    return scheme if scheme in SCHEMES else None


# The Debian and Ubuntu releases since 2012, and the folders CRAN serves
# (https://cloud.r-project.org/bin/linux/, read 2026-12-25).
_RELEASES = (
    "wheezy jessie stretch buster bullseye bookworm trixie forky sid"
    " precise quantal raring saucy trusty utopic vivid wily xenial yakkety zesty"
    " artful bionic cosmic disco eoan focal groovy hirsute impish jammy kinetic lunar"
    " mantic noble oracular plucky questing resolute stonking tenacious"
    " stretch-cran35 buster-cran35 buster-cran40 bullseye-cran40 bookworm-cran40"
    " bookworm-cran46 trixie-cran40 trixie-cran46 trusty-cran35 xenial-cran35"
    " xenial-cran40 bionic-cran35 bionic-cran40 focal-cran40 hirsute-cran40"
    " impish-cran40 jammy-cran40 noble-cran40 resolute-cran40"
).split()
# The folders of a flat repository that say nothing of whose it is, word for word:
# plain words and those. The server keeps the same ones
# (tests/fixtures/dnf_state/repository_labels.json, its copy).
PLAIN_FOLDERS = frozenset(
    ". binary stable testing unstable main all deb debian ubuntu amd64 arm64 release"
    " releases".split() + _RELEASES
)
# The suites and the components of several words that are no piece of an address: a
# release's ("jammy/mongodb-org/7.0", "bookworm/updates"), and Debian's and Ubuntu's
# own components ("main/debian-installer", "updates/main").
_KNOWN_PATHS = re.compile(
    rf"(?:{'|'.join(_RELEASES)})(?:-(?:updates|security|proposed|backports))?/.*"
    r"|(?:(?:old)*stable|testing)/updates"
    r"|(?:updates/)?(?:main|contrib|non-free|non-free-firmware|restricted|universe"
    r"|multiverse)(?:/(?:debug|debian-installer))?"
)
# The ends of a suite that the server reads: a mark keeps them.
_KINDS = re.compile(r"-backports(?:-sloppy)?\Z|-security\Z")


def is_suite_word(text):
    """Whether a suite or a component is a word, or a path we know."""
    if not _word(text, _SUITE_SIGNS):
        return False
    return "/" not in text or _KNOWN_PATHS.fullmatch(text) is not None


def component_label(component):
    """A component as it is written when it is a word or a path we know, else None. It
    is judged whole, and one as long as NAME_MAX is none, as a suite is then a mark."""
    component = _scrub(component) or ""
    fits = 0 < len(component) < NAME_MAX
    return component if fits and is_suite_word(component) else None


def suite_label(release):
    """The suite as written in sources, when it is a word or a path we know. A flat
    repository has a folder there, which ends with "/": sent as it is when each of its
    parts is a word we know ("./", "stable/", "jammy-cran40/"). Any other is a mark of
    eight characters that tells two of one host apart (by their first 64 characters),
    and so is one as long as that: cut, its last word may be the start of another."""
    dist = _scrub(release, NAME_MAX)
    if dist is None:
        return None
    if len(dist) < NAME_MAX:
        if is_suite_word(dist) and not dist.endswith("/"):
            return dist
        if all(part in PLAIN_FOLDERS for part in dist.split("/") if part):
            return dist
    mark = hashlib.sha256(dist.encode("utf-8")).hexdigest()[:8]
    kind = _KINDS.search(dist)
    return f"({mark}){kind.group() if kind else ''}"


def repository_identity(repo_uri, base_uri):
    """The identity of the suite apt lists at base_uri (indextargets'
    Base-URI) under repo_uri (its Repo-URI), or None when apt printed a URI
    this cannot read. The suite part is what Base-URI adds to Repo-URI,
    because apt appends it after a query (`https://h/p?token=x/dists/s/`)."""
    if not base_uri.startswith(repo_uri):
        return None
    suite_path = base_uri.removeprefix(repo_uri).strip("/")
    if suite_path == ".":
        suite_path = ""
    scheme, sep, rest = repo_uri.partition(":")
    scheme = scheme.lower()
    if not sep or not scheme:
        return None
    suite_suffix = "/" + suite_path if suite_path else ""
    if scheme.split("+")[-1] in _HOSTLESS:
        rest = rest.split("?", 1)[0].split("#", 1)[0].rstrip("/")
        key_string = f"{scheme}:{rest}{suite_suffix}"
        return RepositoryIdentity(
            scheme_label(scheme), scheme, key_string, None, "scheme"
        )
    try:
        split = urlsplit(repo_uri)
        hostname = split.hostname
        port = split.port
    except ValueError:
        return None
    if not hostname:
        return None
    host = hostname.lower()
    netloc = f"[{host}]" if ":" in host else host
    if port is not None and port != _DEFAULT_PORTS.get(scheme.split("+")[-1]):
        netloc = f"{netloc}:{port}"
    path = split.path.rstrip("/")
    key_string = f"{netloc}{path}{suite_suffix}"
    if scheme not in _CHECKABLE:
        detail = "scheme"
    elif split.username is not None or split.password is not None:
        detail = "userinfo"
    elif split.query or split.fragment or "?" in repo_uri:
        detail = "query"
    else:
        detail = None
    check_base = None
    if detail is None:
        suite_dir = suite_path + "/" if suite_path else ""
        check_base = f"{scheme}://{split.netloc}{path}/{suite_dir}"
    # An "@" in the suite: the line was cut inside its address, the host too.
    label = host_label(split) if "@" not in suite_path else None
    return RepositoryIdentity(
        label or scheme_label(scheme), scheme, key_string, check_base, detail
    )


# --- Release files ------------------------------------------------------------

# Characters apt's URItoFileName escapes (apt-pkg/contrib/strutl.cc), besides
# controls, space and non-ASCII bytes.
_APT_QUOTED = set('\\|{}[]<>"^~_=!@#$%*')


def _apt_quote(text):
    out = []
    for byte in text.encode("utf-8"):
        char = chr(byte)
        if byte <= 0x20 or byte >= 0x7F or char in _APT_QUOTED:
            out.append("%%%02x" % byte)
        else:
            out.append(char)
    return "".join(out).replace("/", "_")


def release_prefix(filename, meta_key):
    """The list-file prefix a suite's release file shares with this target.

    apt names a target's list file URItoFileName(Base-URI + MetaKey) and the
    release file URItoFileName(Base-URI + "InRelease"); the escaping works
    character by character, so the target's file name minus its escaped
    MetaKey is the release file's name minus "InRelease"."""
    escaped = _apt_quote(meta_key)
    if not filename.endswith(escaped):
        return None
    return filename[: -len(escaped)]


def _find_release(prefix):
    """(path, name, stat) of the suite's InRelease, else its Release, else
    None (apt has no index for the suite)."""
    for name in ("InRelease", "Release"):
        path = _path(prefix + name)
        st = _stat(path)
        if st is not None and stat.S_ISREG(st.st_mode):
            return path, name, st
    return None


def parse_release(text):
    """(fields, listed) of a release file: header fields with lowercased
    names, and {name: size} of the files its checksum lists name."""
    fields = {}
    listed = {}
    lines = text.splitlines()
    start = 0
    if lines and lines[0].startswith("-----BEGIN PGP SIGNED MESSAGE"):
        start = 1
        while start < len(lines) and lines[start].strip():
            start += 1
        start += 1
    for line in lines[start:]:
        if line.startswith("-----BEGIN PGP SIGNATURE") or not line.strip():
            break
        if line[0] in " \t":
            parts = line.split()
            size = parts[1] if len(parts) == 3 else ""
            if size.isascii() and size.isdigit() and len(size) <= SIZE_MAX_DIGITS:
                listed.setdefault(parts[2], int(parts[1]))
            continue
        key, sep, value = line.partition(":")
        if sep:
            fields[key.strip().lower()] = value.strip()
    return fields, listed


def _read_file(path, limit):
    """At most limit bytes of a regular file, None when it is not one or
    cannot be read."""
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))
    except OSError:
        return None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return None
        with os.fdopen(fd, "rb") as handle:
            fd = None
            return handle.read(limit)
    except OSError:
        return None
    finally:
        if fd is not None:
            os.close(fd)


_COMPRESSION_EXTS = {"gz", "xz", "bz2", "lzma", "zst", "lz4"}


def target_expected(target, fields, listed):
    """True when apt would keep an index file for this target, as its
    debReleaseIndex decides: the target's architecture is one the release's
    Architectures field names (when it has one: bookworm-security names no
    "all"), it is not an "all" index the release's
    No-Support-for-Architecture-all names, and the release file lists it (in
    any compression) as a non-empty file (apt keeps no list file for an empty
    index: bookworm-updates' contrib). A target the release does not list (a
    foreign architecture, a language the repository does not translate) is
    not missing."""
    meta = target.get("MetaKey", "")
    arch = target.get("Architecture")
    architectures = fields.get("architectures", "").split()
    if arch and architectures and arch not in architectures:
        return False
    if (
        arch == "all"
        and target.get("Created-By")
        in fields.get("no-support-for-architecture-all", "").split()
    ):
        return False
    if listed is None:
        return True
    if listed.get(meta) == 0:
        return False
    if meta in listed:
        return True
    prefix = meta + "."
    return any(
        name.startswith(prefix) and name.removeprefix(prefix) in _COMPRESSION_EXTS
        for name in listed
    )


# --- dpkg ---------------------------------------------------------------------


def _order(char):
    if char == "~":
        return -1
    if char in "0123456789":
        return 0
    if char.isascii() and char.isalpha():
        return ord(char)
    return ord(char) + 256


def _verrevcmp(a, b):
    """dpkg's verrevcmp (lib/dpkg/version.c)."""
    i = j = 0
    while i < len(a) or j < len(b):
        first_diff = 0
        while (i < len(a) and a[i] not in "0123456789") or (
            j < len(b) and b[j] not in "0123456789"
        ):
            ac = _order(a[i]) if i < len(a) else 0
            bc = _order(b[j]) if j < len(b) else 0
            if ac != bc:
                return ac - bc
            i += 1
            j += 1
        while i < len(a) and a[i] == "0":
            i += 1
        while j < len(b) and b[j] == "0":
            j += 1
        while (
            i < len(a)
            and a[i] in "0123456789"
            and j < len(b)
            and b[j] in ("0123456789")
        ):
            if not first_diff:
                first_diff = ord(a[i]) - ord(b[j])
            i += 1
            j += 1
        if i < len(a) and a[i] in "0123456789":
            return 1
        if j < len(b) and b[j] in "0123456789":
            return -1
        if first_diff:
            return first_diff
    return 0


def _split_version(version):
    epoch, sep, rest = version.partition(":")
    if not sep:
        epoch, rest = "0", version
    upstream, sep, revision = rest.rpartition("-")
    if not sep:
        upstream, revision = rest, ""
    try:
        epoch_n = int(epoch)
    except ValueError:
        epoch_n = 0
    return epoch_n, upstream, revision


def compare_versions(a, b):
    """dpkg --compare-versions: negative, 0 or positive."""
    ea, ua, ra = _split_version(a)
    eb, ub, rb = _split_version(b)
    if ea != eb:
        return ea - eb
    result = _verrevcmp(ua, ub)
    if result:
        return result
    return _verrevcmp(ra, rb)


_DPKG_FORMAT = (
    "${db:Status-Status}\t${db:Status-Want}\t${binary:Package}\t"
    "${Package}\t${Architecture}\t${Version}\n"
)


def _read_dpkg(reader):
    """({binary:Package and Package: (status, want, package, arch, version)},
    the sorted binary:Package names of what is on disk: every status but the
    two dpkg guarantees have no files, as the package inventory reads it)."""
    rc, out, _err = reader.run(["dpkg-query", "-W", "-f", _DPKG_FORMAT])
    if rc != 0:
        raise AptStateError("dpkg_failed")
    packages = {}
    installed = set()
    for line in out.splitlines():
        parts = line.split("\t")
        if len(parts) != 6:
            continue
        status, want, binary, package, arch, version = parts
        row = (status, want, package, arch, version)
        packages[binary] = row
        packages.setdefault(package, row)
        if binary and status not in _DPKG_STATUS_ABSENT:
            installed.add(binary)
    return packages, sorted(installed)


def _held(packages):
    rows = {}
    for status, want, package, arch, version in packages.values():
        if want == "hold" and status not in _DPKG_STATUS_ABSENT:
            rows[(package, arch)] = {
                "name": _scrub(package),
                "arch": _scrub(arch),
                "version": _scrub(version),
            }
    held = [rows[k] for k in sorted(rows)]
    return held[:MAX_HELD], len(held) > MAX_HELD


def _kernel_owners(reader):
    """[(package, release)] for each /boot/vmlinuz-<release> dpkg knows."""
    rc, out, _err = reader.run(["dpkg-query", "-S", BOOT_KERNEL_PREFIX + "*"])
    if rc == 1:
        return []
    if rc != 0:
        raise AptStateError("dpkg_failed")
    owners = []
    for line in out.splitlines():
        if line.startswith("diversion by"):
            continue
        names, sep, path = line.rpartition(": ")
        if not sep or not path.startswith(BOOT_KERNEL_PREFIX):
            continue
        release = path.removeprefix(BOOT_KERNEL_PREFIX)
        for name in names.split(","):
            if name.strip():
                owners.append((name.strip(), release))
    return owners


_NATURAL = re.compile(r"(\d+)")


def _natural(text):
    return [int(p) if p.isdigit() else p for p in _NATURAL.split(text)]


def _running_release():
    return os.uname().release


# A flavour segment starts with a letter; a Raspberry Pi build counter
# (6.1.0-rpi7-rpi-v8: rpi7, then rpi8, ...) and a release candidate
# (6.7-rc7-amd64, 6.9.0-rc1) are the letter-led segments that are not one.
_FLAVOUR_START = re.compile(r"[A-Za-z]")
_NOT_FLAVOUR = re.compile(r"(?:rpi|rc)[0-9]+")


def _flavour(release):
    """The kernel flavour of a release (#348): its '-' segments from the
    first that starts with a letter, a Raspberry Pi build counter and a
    release candidate skipped.

    6.1.0-28-amd64, 6.12.38+deb13-amd64, 6.10.6+bpo-amd64 and
    5.10.0-0.deb10.16-amd64 are amd64 and 6.1.0-28-rt-amd64 is rt-amd64;
    6.8.0-45-generic, -lowlatency and -generic-64k are three; 6.8.12-4-pve
    and 5.15.158-2-pve are pve, whatever the package (pve-kernel-*,
    proxmox-kernel-*, -signed or not); 6.1.0-rpi7-rpi-v8 and
    6.6.31+rpt-rpi-v8 are rpi-v8, 6.6.31+rpt-rpi-2712 is rpi-2712;
    6.7-rc7-amd64 is amd64 and 6.9.0-rc1 is '', as their final releases. A
    digit-led flavour reads from its first letter-led segment: 686-pae is
    pae and 686 is '' (still two). Known miss, accepted: mips 4kc-malta and
    5kc-malta both read malta (the agent ships for x86_64 and aarch64 only).

    A flavour is a fact of the RELEASE, not of the package name that
    embeds it: keyed on the name, a signed and an unsigned build of one
    flavour (proxmox-kernel-<r>-signed, linux-image-unsigned-<r>) and
    pve-kernel-5.15 against proxmox-kernel-6.8 would read as two flavours,
    hiding the newer kernel a reboot would bring, and a running kernel whose
    package is gone would have no flavour at all."""
    parts = release.split("-")
    for i, part in enumerate(parts):
        if _FLAVOUR_START.match(part) and not _NOT_FLAVOUR.fullmatch(part):
            return "-".join(parts[i:])
    return ""


def _kernel(owners, packages):
    """The reboot.kernel facts: the running release, its package and whether
    that package is installed, and the newest installed kernel package of the
    running kernel's flavour (#348), null when no other release of that
    flavour is installed."""
    running = _running_release()
    installed = []
    for name, release in owners:
        row = packages.get(name)
        if row is None or row[0] in _DPKG_STATUS_ABSENT or not row[4]:
            continue
        installed.append((row[2], row[4], release))
    running_package = None
    for package, _version, release in installed:
        if release == running:
            running_package = package
            break
    flavour = _flavour(running)
    same_flavour = [c for c in installed if _flavour(c[2]) == flavour]
    newest = None
    if any(c[2] != running for c in same_flavour):
        for candidate in same_flavour:
            if newest is None:
                newest = candidate
                continue
            order = compare_versions(candidate[1], newest[1])
            if order > 0 or (
                order == 0 and _natural(candidate[2]) > _natural(newest[2])
            ):
                newest = candidate
    return {
        "running": _scrub(running),
        "running_package": _scrub(running_package),
        "running_package_installed": running_package is not None,
        "newest_installed": (
            None
            if newest is None
            else {
                "package": _scrub(newest[0]),
                "version": _scrub(newest[1]),
                "release": _scrub(newest[2]),
            }
        ),
    }


# --- What is pending (step 2) --------------------------------------------------

# Caps (the eng review): rows past them are cut and the list named in its
# section's `truncated`.
MAX_POLICY = 10000
MAX_UPGRADE = 5000
MAX_KEPT_BACK = 1000
MAX_PHASING = 1000
# Repositories offering one version: a few in practice (-updates and
# -security, http and a mirror); the cap only bounds a hostile listing.
MAX_VERSION_KEYS = 16

SIMULATE_ARGV = [
    "apt-get",
    "-s",
    "-o",
    "Debug::NoLocking=true",
    "-o",
    "quiet=1",
    "dist-upgrade",
]

# The section headers apt-get prints (apt-private/private-output.cc). apt 3.0
# prints the second form only under APT::Output-Version 30, which the `apt`
# binary sets for itself and apt-get does not, unless the host's apt.conf
# sets it. apt before 2.7 has no phasing header: it lists a phased-out
# upgrade as kept back (its candidate reads "(phased N%)" in `policy`).
_KEPT_BACK_HEADERS = (
    "The following packages have been kept back:",
    "Not upgrading:",
)
_PHASING_HEADERS = (
    "The following upgrades have been deferred due to phasing:",
    "Not upgrading yet due to phasing:",
)

# Inst <name>[:<arch>] [<installed>] (<version> <releases> [<arch>]) [...]:
# the releases ("Debian-Security:12/oldstable-security, ...") may hold
# spaces, so the version is the first word and the arch the first bracket
# that closes the parenthesis.
_INST = re.compile(r"^Inst (\S+) (?:\[(\S+)\] )?\((\S+) .*?\[([^\[\]\s]+)\]\)")
# A version line of the table: " *** <version> <priority> [(phased N%)]" for
# the installed one, five spaces before any other.
_POLICY_VERSION = re.compile(
    r"^(?: \*\*\* |     )(\S+) (-?\d+)(?: \(phased (\d+)%\))?$"
)
# A source line under it: at least seven spaces, the priority, the index's
# description (or the dpkg status file's path).
_POLICY_SOURCE = re.compile(r"^ {7,}(-?\d+) (.+)$")


def split_arch(full, native):
    """(name, arch) of a package as apt names it: `name:arch` for an
    architecture other than the native one, the bare name for the native one
    (an Architecture: all package included)."""
    name, sep, arch = full.partition(":")
    if sep and arch:
        return name, arch
    return full, native


def parse_policy(text, descriptions, native):
    """{(name, arch): {installed, candidate, versions}} of `apt-cache policy
    <names>`; each version {version, priority, phased, keys} in apt's order
    (newest first), its keys the repositories (by key) whose index lists it.
    A source line naming no configured target (the dpkg status file, which
    lists the installed version) adds no key."""
    rows = {}
    row = None
    version = None
    # The row's versions by string: a table can hold thousands.
    seen = {}
    for line in text.splitlines():
        if not line.strip():
            continue
        if line[0] != " ":
            row = version = None
            seen = {}
            if line.endswith(":") and len(line) > 1:
                row = {"installed": None, "candidate": None, "versions": []}
                rows[split_arch(line[:-1], native)] = row
            continue
        if row is None:
            continue
        if line.startswith("  Installed: "):
            value = line.split(":", 1)[1].strip()
            row["installed"] = None if value == "(none)" else value
            continue
        if line.startswith("  Candidate: "):
            value = line.split(":", 1)[1].strip()
            row["candidate"] = None if value == "(none)" else value
            continue
        match = _POLICY_VERSION.match(line)
        if match:
            # apt lists one version string twice when two builds of it
            # differ (a local rebuild beside the repository's): one entry,
            # the sources of both, the higher priority, a phased percentage
            # either line carries.
            phased = int(match.group(3)) if match.group(3) else None
            version = seen.get(match.group(1))
            if version is not None:
                version["priority"] = max(version["priority"], int(match.group(2)))
                if version["phased"] is None:
                    version["phased"] = phased
            else:
                version = {
                    "version": match.group(1),
                    "priority": int(match.group(2)),
                    "phased": phased,
                    "keys": set(),
                }
                seen[version["version"]] = version
                row["versions"].append(version)
            continue
        match = _POLICY_SOURCE.match(line)
        if match and version is not None:
            version["keys"] |= descriptions.get(match.group(2), set())
    return rows


def parse_upgrade(text, native):
    """(install, kept_back, phasing) of `apt-get -s dist-upgrade`: install is
    [(name, arch, from or None, to)] from its Inst lines, the two others
    [(name, arch)] from the lists under their headers."""
    install = []
    lists = {"kept_back": [], "phasing": []}
    section = None
    for line in text.splitlines():
        if line.startswith("Inst "):
            section = None
            match = _INST.match(line)
            if match:
                name, _arch = split_arch(match.group(1), native)
                arch = match.group(4)
                install.append(
                    (
                        name,
                        native if arch == "all" else arch,
                        match.group(2),
                        match.group(3),
                    )
                )
            continue
        if line[:1] == " ":
            if section is not None:
                # APT::Get::Show-Versions prints "   name (old => new)".
                words = line.split()
                if "(" in line:
                    words = words[:1]
                lists[section].extend(split_arch(w, native) for w in words)
            continue
        header = line.strip()
        if header in _KEPT_BACK_HEADERS:
            section = "kept_back"
        elif header in _PHASING_HEADERS:
            section = "phasing"
        else:
            section = None
    return install, lists["kept_back"], lists["phasing"]


def _capped(rows, limit):
    return rows[:limit], len(rows) > limit


def _keys(version):
    return sorted(version["keys"])[:MAX_VERSION_KEYS]


def _policy_versions(row):
    """The versions the server reads: the installed one, the candidate, and
    the newest of the table when it is neither (a pin or phasing keeps a
    lower candidate): never the whole table, which a repository keeping
    every release (docker-ce: over a hundred) would fill."""
    versions = row["versions"]
    wanted = {row["installed"], row["candidate"]}
    if versions:
        wanted.add(versions[0]["version"])
    return [
        {
            "version": _scrub(v["version"]),
            "priority": v["priority"],
            "phased": v["phased"],
            "keys": _keys(v),
        }
        for v in versions
        if v["version"] in wanted
    ]


def _name_arch(name, arch):
    return {"name": _scrub(name), "arch": _scrub(arch, NAME_MAX)}


# The last failure logged per section, so a host where apt keeps failing
# logs it at error once, then at debug while the message stays the same.
_pending_failures = {}


def _run_pending(reader, argv, section):
    """A step 2 command's stdout, or None when it failed: a non-zero exit, a
    timeout or a command that cannot start makes only its own section
    unknown, so what step 1 read still ships. Logged with apt's first `E:`
    line (secrets redacted)."""
    try:
        rc, out, err = reader.run(argv)
    except AptStateError as e:
        rc, out, err = None, "", ""
        detail = e.reason
    else:
        if rc == 0:
            _pending_failures.pop(section, None)
            return out
        errors = [line for line in err.splitlines() if line.startswith("E: ")]
        detail = errors[0] if errors else f"exit status {rc}"
    message = f"apt_state: {section} not read: {log_safe(detail)}"
    repeated = _pending_failures.get(section) == message
    _pending_failures[section] = message
    log(message, "debug" if repeated else "error")
    return None


def _read_pending(reader, installed, descriptions, dirs):
    """(policy, upgrade) sections without their hash: the simulated
    dist-upgrade, then one `apt-cache policy` of every installed package
    (dpkg's ${binary:Package}: arch-qualified where dpkg qualifies it) plus
    every name only an Inst line carries (a new kernel ABI). Either is None
    when its command fails (unmet dependencies, say; `_run_pending`):
    unknown, never an empty list."""
    native = dirs.get("ARCH")
    # apt-get turns locking off for a simulation only when not root: an agent
    # running as root would otherwise hold dpkg's lock for the run, and a
    # root apt started meanwhile would fail. quiet=1 is what a pipe gets
    # unless apt.conf sets quiet: 2 would drop the kept-back and phasing
    # lists while the Inst lines stay.
    out = _run_pending(reader, SIMULATE_ARGV, "upgrade")
    simulated = None if out is None else parse_upgrade(out, native)
    # An Inst row's package under the name dpkg gives it when installed
    # (libc6:amd64 for a Multi-Arch: same one), so it is asked once.
    by_pair = {split_arch(name, native): name for name in installed}
    inst_names = []
    if simulated is not None:
        inst_names = [
            by_pair.get((name, arch)) or (name if arch == native else f"{name}:{arch}")
            for name, arch, _from, _to in simulated[0]
        ]
    # Inst names first: each Inst row takes its keys from policy, so they
    # are never the names a cap cuts.
    names = list(dict.fromkeys(inst_names + installed))
    names, names_cut = _capped(names, MAX_POLICY)
    table = {}
    policy = None
    policy_ok = True
    if names:
        out = _run_pending(reader, ["apt-cache", "policy", *names], "policy")
        policy_ok = out is not None
        if policy_ok:
            table = parse_policy(out, descriptions, native)
    if policy_ok:
        rows = [
            {
                **_name_arch(name, arch),
                "installed": _scrub(row["installed"]),
                "candidate": _scrub(row["candidate"]),
                "versions": _policy_versions(row),
            }
            for (name, arch), row in sorted(
                table.items(), key=lambda item: (item[0][0], item[0][1] or "")
            )
        ]
        rows, rows_cut = _capped(rows, MAX_POLICY)
        policy = {"rows": rows, "truncated": names_cut or rows_cut}
    if simulated is None:
        return policy, None
    install, kept_back, phasing = simulated
    install_rows = []
    for name, arch, old, new in sorted(set(install), key=lambda r: (r[0], r[1] or "")):
        row = table.get((name, arch))
        offered = (
            [] if row is None else [v for v in row["versions"] if v["version"] == new]
        )
        install_rows.append(
            {
                **_name_arch(name, arch),
                "from": _scrub(old),
                "to": _scrub(new),
                # Unknown (null) when policy could not be read.
                "keys": (
                    None if policy is None else _keys(offered[0]) if offered else []
                ),
            }
        )

    def names_of(pairs):
        return [
            _name_arch(n, a)
            for n, a in sorted(set(pairs), key=lambda p: (p[0], p[1] or ""))
        ]

    install_rows, install_cut = _capped(install_rows, MAX_UPGRADE)
    kept_rows, kept_cut = _capped(names_of(kept_back), MAX_KEPT_BACK)
    phasing_rows, phasing_cut = _capped(names_of(phasing), MAX_PHASING)
    upgrade = {
        "install": install_rows,
        "kept_back": kept_rows,
        "phasing": phasing_rows,
        "truncated": {
            "install": install_cut,
            "kept_back": kept_cut,
            "phasing": phasing_cut,
        },
    }
    return policy, upgrade


def section_hash(section):
    """sha256 of a step 2 section's content (its own `hash` left out)."""
    text = json.dumps(section, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _with_hash(section):
    if section is None:
        return None
    return {"hash": section_hash(section), **section}


# --- Consistency --------------------------------------------------------------


def _lock_ids(paths):
    ids = set()
    for path in paths:
        st = _stat(_path(path))
        if st is not None:
            ids.add((os.major(st.st_dev), os.minor(st.st_dev), st.st_ino))
    return ids


def locked(paths):
    """True when /proc/locks shows a lock on one of these files (dpkg's and
    apt's locks are fcntl locks; the files themselves are root-only)."""
    ids = _lock_ids(paths)
    if not ids:
        return False
    data = _read_file(_path(PROC_LOCKS), PROC_LOCKS_MAX_BYTES)
    if data is None:
        return False
    for line in data.decode("ascii", "replace").splitlines():
        for field in line.split():
            parts = field.split(":")
            if len(parts) != 3:
                continue
            try:
                lock_id = (int(parts[0], 16), int(parts[1], 16), int(parts[2]))
            except ValueError:
                continue
            if lock_id in ids:
                return True
    return False


def dpkg_interrupted(admin_dir):
    """dpkg left a journal in updates/ (apt's own "dpkg was interrupted")."""
    try:
        names = os.listdir(_path(os.path.join(admin_dir, "updates")))
    except OSError:
        return False
    return any(name.isdigit() for name in names)


def _snapshot(lists_dir, status_file):
    """What a concurrent apt update or dpkg run moves: the release files and
    the dpkg status file."""
    status = _stat(_path(status_file))
    entries = []
    try:
        names = sorted(os.listdir(_path(lists_dir)))
    except OSError:
        names = []
    for name in names:
        if name.endswith("_InRelease") or name.endswith("_Release"):
            st = _stat(_path(os.path.join(lists_dir, name)))
            if st is not None:
                entries.append((name, st.st_mtime_ns, st.st_size))
    return (None if status is None else status.st_mtime_ns, tuple(entries))


# --- The read -----------------------------------------------------------------


class _State:
    """One consistent read."""

    def __init__(self):
        self.suites = []
        self.suites_truncated = False
        # Some suite's components list was cut at MAX_COMPONENTS.
        self.components_truncated = False
        self.targets_without_index = []
        self.targets_truncated = False
        self.unreadable_sources = 0
        self.held = []
        self.held_truncated = False
        self.kernel = None
        # [{key, scheme, url or None, detail, mtime}], one per suite kept.
        self.check_targets = []
        # Step 2 sections (without their hash), None when apt failed them.
        self.policy = None
        self.upgrade = None


def _read_once(reader, dirs):
    state = _State()
    rc, rel_out, _rel_err = reader.run(["apt-get", "indextargets"])
    if rc != 0:
        raise AptStateError("apt_failed")
    rc, norel_out, norel_err = reader.run(
        ["apt-get", "indextargets", "--no-release-info"]
    )
    if rc != 0:
        raise AptStateError("apt_failed")
    unreadable = set()
    for line in norel_err.splitlines():
        match = _UNREADABLE.match(line)
        if match and is_sources_path(match.group(1), dirs):
            unreadable.add(match.group(1))
    state.unreadable_sources = len(unreadable)

    indexed = {(r.get("Base-URI"), r.get("MetaKey")) for r in parse_records(rel_out)}
    groups = {}
    for record in parse_records(norel_out):
        base = record.get("Base-URI")
        repo = record.get("Repo-URI")
        meta = record.get("MetaKey")
        filename = record.get("Filename")
        if not (base and repo and meta and filename):
            continue
        group = groups.setdefault(base, {"repo": repo, "targets": [], "prefix": None})
        group["targets"].append(record)
        if group["prefix"] is None:
            group["prefix"] = release_prefix(filename, meta)

    suites = {}
    missing = {}
    # apt-cache policy names a version's source by its target's Description
    # (apt prints both from one field, without the URI's credentials).
    descriptions = {}
    for base in sorted(groups):
        group = groups[base]
        identity = repository_identity(group["repo"], base)
        if identity is None:
            log("apt_state: skipped a source whose URI apt printed oddly", "debug")
            continue
        for target in group["targets"]:
            if target.get("Description"):
                descriptions.setdefault(target["Description"], set()).add(identity.key)
        release = _find_release(group["prefix"]) if group["prefix"] else None
        fields, listed = {}, None
        if release is not None:
            path, _name, st = release
            unindexed = [
                t for t in group["targets"] if (base, t["MetaKey"]) not in indexed
            ]
            limit = RELEASE_FILE_MAX_BYTES + 1 if unindexed else RELEASE_HEADER_BYTES
            data = _read_file(path, limit)
            if data is not None:
                fields, listed = parse_release(data.decode("utf-8", "replace"))
                if len(data) > RELEASE_FILE_MAX_BYTES:
                    listed = None
            _merge_suite(suites, identity, group, release, fields)
        for target in group["targets"]:
            if (base, target["MetaKey"]) in indexed:
                continue
            if release is not None and not target_expected(target, fields, listed):
                continue
            entry = {
                "key": identity.key,
                "host": identity.host,
                "scheme": scheme_label(identity.scheme),
                "dist": suite_label(target.get("Release")),
                "component": component_label(target.get("Component")),
                "identifier": _scrub(target.get("Identifier"), NAME_MAX),
                "architecture": _scrub(target.get("Architecture"), NAME_MAX),
                "language": _scrub(target.get("Language"), NAME_MAX),
            }
            sort_key = tuple("" if v is None else v for v in entry.values())
            missing[sort_key] = entry

    ordered = [suites[key] for key in sorted(suites)]
    state.suites_truncated = len(ordered) > MAX_SUITES
    ordered = ordered[:MAX_SUITES]
    for suite in ordered:
        check = suite.pop("_check")
        state.check_targets.append(check)
        components = sorted(suite["components"])
        if len(components) > MAX_COMPONENTS:
            state.components_truncated = True
        suite["components"] = components[:MAX_COMPONENTS]
    state.suites = ordered
    targets = [missing[k] for k in sorted(missing)]
    state.targets_truncated = len(targets) > MAX_TARGETS_WITHOUT_INDEX
    state.targets_without_index = targets[:MAX_TARGETS_WITHOUT_INDEX]

    packages, installed = _read_dpkg(reader)
    state.held, state.held_truncated = _held(packages)
    state.kernel = _kernel(_kernel_owners(reader), packages)
    state.policy, state.upgrade = _read_pending(reader, installed, descriptions, dirs)
    return state


def _merge_suite(suites, identity, group, release, fields):
    """Add a suite, or merge one apt reaches twice (http and https of one
    repository share one key and one release file)."""
    path, name, st = release
    components = {component_label(t.get("Component")) for t in group["targets"]}
    components.discard(None)
    check = {
        "key": identity.key,
        "scheme": identity.scheme,
        "url": identity.check_base + name if identity.check_base else None,
        "detail": identity.skip_detail,
        "mtime": st.st_mtime,
    }
    existing = suites.get(identity.key)
    if existing is not None:
        existing["components"] |= components
        if identity.scheme == "https" and existing["scheme"] != "https":
            existing["scheme"] = "https"
            existing["_check"] = check
        return
    suites[identity.key] = {
        "key": identity.key,
        "host": identity.host,
        "scheme": scheme_label(identity.scheme),
        "dist": suite_label(group["targets"][0].get("Release")),
        "origin": _scrub(fields.get("origin")),
        "label": _scrub(fields.get("label")),
        "suite": _scrub(fields.get("suite")),
        "codename": _scrub(fields.get("codename")),
        "date": _iso_date(fields.get("date")),
        "valid_until": _iso_date(fields.get("valid-until")),
        "release_file": name,
        "components": components,
        "check": None,
        "_check": check,
    }


def _consistent_read(reader, dirs, sleep):
    """_read_once between two snapshots: retried once when apt or dpkg moved
    meanwhile, an error when they move again or hold their lock."""
    lists_dir, status_file = dirs["LISTS"], dirs["STATUS"]
    admin_dir = os.path.dirname(status_file.rstrip("/"))
    if dpkg_interrupted(admin_dir):
        raise AptStateError("dpkg_interrupted")
    lock_paths = [
        os.path.join(lists_dir, "lock"),
        os.path.join(admin_dir, "lock"),
        os.path.join(admin_dir, "lock-frontend"),
    ]
    reason = "busy"
    for attempt in range(2):
        if attempt:
            if reason == "locked" and sleep(LOCK_WAIT):
                break
        if locked(lock_paths):
            reason = "locked"
            continue
        before = _snapshot(lists_dir, status_file)
        state = _read_once(reader, dirs)
        after = _snapshot(lists_dir, status_file)
        if before != after:
            reason = "busy"
            continue
        if locked(lock_paths):
            reason = "locked"
            continue
        return state
    raise AptStateError(reason)


# --- Host facts outside apt ---------------------------------------------------


def _is_zero(value):
    """The shell's `-eq 0` on an apt-config value: "0", "00", " 0"."""
    try:
        return int((value or "").strip()) == 0
    except ValueError:
        return False


def _periodic(settings, now, identities):
    raw = settings.get("apt::periodic::update-package-lists")
    enabled, interval = parse_update_interval(raw)
    if _is_zero(settings.get("apt::periodic::enable")):
        # apt.systemd.daily exits at once under APT::Periodic::Enable "0".
        enabled, interval = False, 0
    stamp = _stat(_path(UPDATE_STAMP))
    timer = _stat(_path(TIMER_STAMP))
    identities["update_stamp"] = None if stamp is None else stamp.st_mtime_ns
    identities["timer_stamp"] = None if timer is None else timer.st_mtime_ns
    return {
        "update_package_lists": _scrub(raw, NAME_MAX),
        "enabled": enabled,
        "interval_s": interval,
        "update_stamp_age_s": None if stamp is None else _age(stamp.st_mtime, now),
        "timer_last_trigger_age_s": (
            None if timer is None else _age(timer.st_mtime, now)
        ),
    }


def _reboot_pkgs():
    data = _read_file(_path(REBOOT_REQUIRED_PKGS), REBOOT_PKGS_MAX_BYTES)
    if data is None:
        return [], False
    names = []
    seen = set()
    for line in data.decode("utf-8", "replace").splitlines():
        name = _scrub(line.strip())
        if name and name not in seen:
            seen.add(name)
            names.append(name)
    return names[:MAX_REBOOT_PKGS], len(names) > MAX_REBOOT_PKGS


_CONTAINER_NAME = re.compile(r"^[a-z0-9_-]{1,32}$")


def _container():
    data = _read_file(_path(CONTAINER_MARK), SMALL_FILE_MAX_BYTES)
    if data is not None:
        name = data.decode("ascii", "replace").strip()
        if _CONTAINER_NAME.fullmatch(name):
            return name
    if os.path.exists(_path(DOCKER_MARK)):
        return "docker"
    if os.path.exists(_path(PODMAN_MARK)):
        return "podman"
    return None


def _livepatch_patches():
    try:
        return len(os.listdir(_path(LIVEPATCH_DIR)))
    except OSError:
        return None


def _reboot(kernel, now, identities):
    required = _stat(_path(REBOOT_REQUIRED))
    identities["reboot_required"] = None if required is None else required.st_mtime_ns
    pkgs, truncated = _reboot_pkgs()
    kernel = dict(kernel)
    kernel["container"] = _container()
    return (
        {
            "required": required is not None,
            "required_age_s": (
                None if required is None else _age(required.st_mtime, now)
            ),
            "pkgs": pkgs,
            "livepatch_patches": _livepatch_patches(),
            "kernel": kernel,
        },
        truncated,
    )


_ZONE = re.compile(r"^[A-Za-z0-9_+-]+(/[A-Za-z0-9_+-]+)*$")


def _timezone():
    """The IANA zone name: /etc/localtime's link, else /etc/timezone."""
    try:
        target = os.readlink(_path(LOCALTIME))
    except OSError:
        target = ""
    if "zoneinfo/" in target:
        name = target.split("zoneinfo/", 1)[1]
        for prefix in ("posix/", "right/"):
            if name.startswith(prefix):
                name = name.removeprefix(prefix)
        if len(name) <= NAME_MAX and _ZONE.fullmatch(name):
            return name
    data = _read_file(_path(TIMEZONE_FILE), SMALL_FILE_MAX_BYTES)
    if data is not None:
        lines = data.decode("ascii", "replace").splitlines()
        name = lines[0].strip() if lines else ""
        if len(name) <= NAME_MAX and _ZONE.fullmatch(name):
            return name
    return None


_ABSENT = object()


def _journal_errors(reader, journal_readable, now, identities):
    """PVE only: pveupdate's failed apt updates over 48 h, newest first, as
    {age_s, unit}. None when the journal cannot be read (never [], which
    would say there was none), _ABSENT off PVE."""
    if not os.path.exists(_path(PVE_UPDATE_BIN)):
        return _ABSENT, False
    if not journal_readable or not journal_policy.unit_allowed(PVE_UNIT):
        return None, False
    try:
        rc, out, err = reader.run(
            [
                "journalctl",
                "--unit",
                PVE_UNIT,
                "--since",
                JOURNAL_WINDOW,
                "--output",
                "json",
                "--lines",
                str(JOURNAL_MAX_LINES),
                "--no-pager",
            ]
        )
    except AptStateError:
        return None, False
    if rc != 0 or "not seeing messages" in err or "insufficient permissions" in err:
        return None, False
    entries = []
    for line in out.splitlines():
        try:
            entry = json.loads(line)
        except ValueError:
            continue
        if not isinstance(entry, dict):
            continue
        message = entry.get("MESSAGE")
        if isinstance(message, list):
            try:
                message = bytes(message).decode("utf-8", "replace")
            except (TypeError, ValueError):
                continue
        if not isinstance(message, str) or PVE_MESSAGE not in message:
            continue
        try:
            stamp = int(entry.get("__REALTIME_TIMESTAMP"))
        except (TypeError, ValueError):
            continue
        unit = entry.get("_SYSTEMD_UNIT")
        entries.append((stamp, _scrub(unit if isinstance(unit, str) else PVE_UNIT)))
    # journalctl keeps the newest JOURNAL_MAX_LINES lines of the unit before
    # the filter: at the cap, an older failure line may have been cut.
    input_capped = len(out.splitlines()) >= JOURNAL_MAX_LINES
    entries.sort(key=lambda item: item[0], reverse=True)
    identities["journal"] = [stamp for stamp, _unit in entries[:MAX_JOURNAL_ERRORS]]
    rows = [
        {"age_s": _age(stamp / 1e6, now), "unit": unit}
        for stamp, unit in entries[:MAX_JOURNAL_ERRORS]
    ]
    return rows, input_capped or len(entries) > MAX_JOURNAL_ERRORS


# --- Repository checks (Amendment A1) -----------------------------------------


class CheckFailure(Exception):
    """A check that got no HTTP answer: dns, connect, tls, timeout, proxy,
    protocol."""

    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


def _check_result(
    outcome, scheme, status=None, remote_date=None, reason=None, detail=None
):
    return {
        "outcome": outcome,
        "scheme": scheme_label(scheme),
        "status": status,
        "remote_date": remote_date,
        "reason": reason,
        "detail": detail,
    }


def _first_setting(settings, names, suffix):
    for name in names:
        value = settings.get(f"acquire::{name}{suffix}")
        if value:
            return value
    return None


def _proxy_for(settings, scheme, host):
    """(proxy URL or None, skip detail or None) the way apt's http method
    picks it: a host-specific setting before the default, https's before
    http's; "DIRECT" means none. A proxy apt would auto-detect, or one with a
    credential or a scheme requests cannot speak, is not used: the check is
    skipped instead."""
    if settings.get(CONFIG_UNREADABLE):
        # apt read a file the agent cannot: its proxy may be there. Never
        # guess DIRECT for a host whose route is unknown.
        return None, "config_unreadable"
    host = (host or "").lower()
    names = ["https", "http"] if scheme == "https" else ["http"]
    value = _first_setting(settings, names, f"::proxy::{host}")
    if not value:
        # apt asks the auto-detect command only for a host with no setting.
        for name in names:
            if settings.get(f"acquire::{name}::proxy-auto-detect") or settings.get(
                f"acquire::{name}::proxyautodetect"
            ):
                return None, "proxy_auto_detect"
        value = _first_setting(settings, names, "::proxy")
    if not value or value.strip().upper() == "DIRECT":
        return None, None
    try:
        split = urlsplit(value.strip())
        split.port
    except ValueError:
        return None, "proxy_scheme"
    if split.scheme.lower() not in _CHECKABLE or not split.hostname:
        return None, "proxy_scheme"
    if split.username is not None or split.password is not None:
        return None, "proxy_credentials"
    return value.strip(), None


def _ca_bundle(settings):
    configured = settings.get("acquire::https::cainfo")
    for path in (configured, SYSTEM_CA_BUNDLE):
        if path and os.path.isfile(_path(path)):
            return _path(path)
    import certifi

    return certifi.where()


def _fetch(url, headers, proxy, timeout, verify, method="GET"):
    """One GET (or HEAD) without redirects: (status, lowercased headers, the first
    CHECK_READ_BYTES of the body read within timeout, whole: False when the
    body was cut, by that cap or that deadline, so it may end anywhere, a
    line included; nothing past the cap is read, a read that could wait on
    a stalled server and lose what was read, so a body that reaches the cap
    is cut, even one that ends there). Raises CheckFailure."""
    import requests
    from urllib3.exceptions import NameResolutionError

    deadline = time.monotonic() + timeout
    session = requests.Session()
    # No environment proxy and no ~/.netrc: the check uses apt's proxy and
    # never a credential.
    session.trust_env = False
    send = session.head if method == "HEAD" else session.get
    try:
        try:
            response = send(
                url,
                headers=headers,
                proxies={"http": proxy, "https": proxy} if proxy else {},
                timeout=(timeout, timeout),
                stream=True,
                allow_redirects=False,
                verify=verify,
            )
        except requests.exceptions.ProxyError:
            raise CheckFailure("proxy")
        except requests.exceptions.SSLError:
            raise CheckFailure("tls")
        except requests.exceptions.Timeout:
            raise CheckFailure("timeout")
        except requests.exceptions.ConnectionError as e:
            reason = getattr(e.args[0], "reason", None) if e.args else None
            if isinstance(reason, NameResolutionError):
                raise CheckFailure("dns")
            raise CheckFailure("connect")
        except requests.exceptions.RequestException:
            raise CheckFailure("protocol")
        try:
            body = bytearray()
            whole = True
            if response.status_code == 200:
                for chunk in response.iter_content(chunk_size=8192):
                    body += chunk
                    if len(body) >= CHECK_READ_BYTES or time.monotonic() > deadline:
                        whole = False
                        break
        except requests.exceptions.Timeout:
            raise CheckFailure("timeout")
        except requests.exceptions.RequestException:
            raise CheckFailure("protocol")
        finally:
            response.close()
        headers_out = {k.lower(): v for k, v in response.headers.items()}
        return (
            response.status_code,
            headers_out,
            bytes(body[:CHECK_READ_BYTES]),
            whole and len(body) <= CHECK_READ_BYTES,
        )
    finally:
        session.close()


_REDIRECTS = (301, 302, 303, 307, 308)

# Fetches abandoned at their deadline and still running (see FETCH_GRACE), by
# suite key: one stuck repository holds back its own suite only, never the
# others, and leaves at most one thread per suite behind.
_stalled_fetches = {}


class FetchStalled(Exception):
    """No request was sent: this suite's earlier, abandoned fetch still runs."""


def _bounded_fetch(url, headers, proxy, timeout, verify, key=None, method="GET"):
    """_fetch on a worker thread abandoned after timeout + FETCH_GRACE, single
    flight per suite: while one of its abandoned fetches still runs, the
    suite reads skipped (its repository was not asked), never an error."""
    key = key or url
    asked = {} if method == "GET" else {"method": method}
    for stale in [k for k, t in _stalled_fetches.items() if not t.is_alive()]:
        del _stalled_fetches[stale]
    if key in _stalled_fetches:
        raise FetchStalled()
    try:
        return call_bounded(
            lambda: _fetch(url, headers, proxy, timeout, verify, **asked),
            timeout + FETCH_GRACE,
            name="apt-repository-check",
        )
    except WorkerTimeout as e:
        _stalled_fetches[key] = e.worker
        raise CheckFailure("timeout")


def _origin(split):
    """(host, port) with the scheme's default port filled in; a URL on its
    scheme's default port is (host, None), so an http repository's redirect
    to https on the same host stays the same origin."""
    port = split.port
    if port == _DEFAULT_PORTS.get(split.scheme.lower()):
        port = None
    return (split.hostname, port)


def check_suite(url, mtime, settings, now, run_deadline=None, key=None):
    """One suite's check: a conditional GET of its release file, within
    CHECK_TIMEOUT and what is left of the run."""
    deadline = time.monotonic() + CHECK_TIMEOUT
    if run_deadline is not None:
        deadline = min(deadline, run_deadline)
    headers = {
        "If-Modified-Since": formatdate(mtime, usegmt=True),
        "User-Agent": f"fivenines-agent/{VERSION} (apt repository check)",
    }
    verify = _ca_bundle(settings)
    first = urlsplit(url)
    plain_http = first.scheme.lower() == "http"
    origin = _origin(first)
    for _hop in range(MAX_REDIRECTS + 1):
        split = urlsplit(url)
        scheme = split.scheme.lower()
        # apt refuses a redirect from https to http, and so does the check.
        downgrade = scheme == "http" and not plain_http
        # What apt refuses too reads as the repository's redirect error.
        if scheme not in _CHECKABLE or split.username or split.password or downgrade:
            return _check_result(
                "error", "http" if plain_http else "https", reason="redirect"
            )
        if _origin(split) != origin:
            # Only within the repository's own host and port: a redirect from
            # a hostile repository (or an on-path party on plain http) must
            # not point the agent at loopback or the local network. apt would
            # follow it: not the repository failing, a check the agent
            # declines to send.
            return _check_result(
                "skipped",
                "http" if plain_http else "https",
                reason="not_checkable",
                detail="redirect_elsewhere",
            )
        final = "http" if plain_http else "https"
        proxy, skip = _proxy_for(settings, scheme, split.hostname)
        if skip:
            return _check_result("skipped", final, reason="not_checkable", detail=skip)
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            if run_deadline is not None and run_deadline <= deadline:
                # The run's time ran out, not the repository's.
                return _check_result("skipped", final, reason="budget")
            return _check_result("error", final, reason="timeout")
        try:
            status, response_headers, body, whole = _bounded_fetch(
                url, headers, proxy, remaining, verify, key
            )
        except FetchStalled:
            return _check_result("skipped", final, reason="stalled")
        except CheckFailure as failure:
            if (
                failure.reason == "timeout"
                and run_deadline is not None
                and run_deadline <= deadline
            ):
                # Its timeout was the run's remainder, not the repository's.
                return _check_result("skipped", final, reason="budget")
            return _check_result("error", final, reason=failure.reason)
        if status in _REDIRECTS and response_headers.get("location"):
            url = urljoin(url, response_headers["location"])
            continue
        if status == 304:
            return _check_result("not_modified", final, status=304)
        if status != 200:
            return _check_result("http_error", final, status=status)
        text = body.decode("utf-8", "replace")
        if not whole:
            # A cut body may end inside a line, and a cut Date reads as
            # another date (10:42:17 as 10:04:00, #407): its fields are read
            # from its whole lines only.
            text = text[: text.rfind("\n") + 1]
        fields, _listed = parse_release(text)
        remote = _iso_date(fields.get("date"))
        if "date" not in fields and not whole and len(body) < CHECK_READ_BYTES:
            # The deadline cut it before the end of its Date line (the cap
            # cannot: the Date is in the header, far inside it). A whole Date
            # line that does not parse is no_date, cut or not.
            if run_deadline is not None and run_deadline <= deadline:
                # The run's remainder cut it, not the repository.
                return _check_result("skipped", final, reason="budget")
            return _check_result("rejected", final, status=200, reason="truncated")
        if remote is None:
            return _check_result("rejected", final, status=200, reason="no_date")
        if _epoch(remote) > now + FUTURE_DATE_TOLERANCE:
            return _check_result("rejected", final, status=200, reason="future_date")
        return _check_result("modified", final, status=200, remote_date=remote)
    return _check_result("error", "http" if plain_http else "https", reason="redirect")


def _checked(target, settings, run_deadline):
    """check_suite, whose failure on an unexpected answer is that suite's
    `protocol` error, never the end of the run (or of the read)."""
    try:
        return check_suite(
            target["url"],
            target["mtime"],
            settings,
            _now(),
            run_deadline,
            key=target["key"],
        )
    except Exception as e:
        log(f"apt_state: repository check failed: {type(e).__name__}", "debug")
        return _check_result("error", target["scheme"], reason="protocol")


def _new_run_id():
    return uuid.uuid4().hex


class RepositoryChecks:
    """The last check run's results, by suite key, kept between hourly reads."""

    def __init__(self):
        self.results = {}
        self.run_id = None
        self.ran_at = None

    def clear(self):
        self.results = {}
        self.run_id = None
        self.ran_at = None

    def due(self, targets):
        if self.ran_at is None:
            return True
        if time.monotonic() - self.ran_at >= CHECK_INTERVAL:
            return True
        # A suite added since the last run gets its check within the hour.
        return any(t["key"] not in self.results for t in targets[:MAX_CHECKS])

    def run(self, targets, settings, budget=CHECK_RUN_BUDGET):
        results = {}
        run_deadline = time.monotonic() + budget
        for target in targets[:MAX_CHECKS]:
            scheme = target["scheme"]
            if target["url"] is None:
                results[target["key"]] = _check_result(
                    "skipped", scheme, reason="not_checkable", detail=target["detail"]
                )
            elif run_deadline - time.monotonic() < CHECK_MIN_TIME:
                results[target["key"]] = _check_result(
                    "skipped", scheme, reason="budget"
                )
            else:
                # Each check has its own deadline (CHECK_TIMEOUT, within the
                # run's): one that hangs is that suite's timeout, and the
                # next suites are checked all the same.
                results[target["key"]] = _checked(target, settings, run_deadline)
        self.results = results
        self.run_id = _new_run_id()
        self.ran_at = time.monotonic()


# --- The payload --------------------------------------------------------------


def _strip_ages(value):
    if isinstance(value, dict):
        return {k: _strip_ages(v) for k, v in value.items() if not k.endswith("age_s")}
    if isinstance(value, list):
        return [_strip_ages(v) for v in value]
    return value


# The step 2 sections, each with its own hash and its config key (a
# top-level scalar: the hash of the section the server stored).
SECTIONS = {"policy": "apt_policy_hash", "upgrade": "apt_upgrade_hash"}


def _hash_view(payload):
    """The payload as its hash covers it: each step 2 section by its own
    hash, so a section sent as {hash, unchanged: true} hashes the same."""
    view = dict(payload)
    for name in SECTIONS:
        section = view.get(name)
        if isinstance(section, dict):
            view[name] = {"hash": section.get("hash")}
    return view


def payload_hash(payload, identities):
    """sha256 of the payload without its ages, plus the identities the ages
    are measured from: an age that only grew changes nothing, a new stamp
    or journal line changes the hash. A step 2 section counts by its own
    hash."""
    material = {"payload": _strip_ages(_hash_view(payload)), "identities": identities}
    text = json.dumps(material, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def collect_apt_state(
    checks,
    journal_readable,
    sleep=None,
    run_checks=None,
    check_budget=CHECK_RUN_BUDGET,
    dpkg_log=None,
):
    """One read: the full payload ({status: ok, hash, ...}) or
    {status: error, reason}. Runs the repository checks when they are due.
    dpkg_log (a dpkg_events.DpkgLog) keeps the cursor of the dpkg events;
    without one, the events of the last 7 days are read."""
    if sleep is None:
        sleep = _sleep
    if run_checks is None:
        run_checks = checks_enabled()
    reader = _Reader()
    try:
        dirs = _apt_dirs(reader)
        settings = _apt_settings(reader)
        state = _consistent_read(reader, dirs, sleep)
    except AptStateError as e:
        return {"status": "error", "reason": e.reason}

    if run_checks:
        if checks.due(state.check_targets):
            checks.run(state.check_targets, settings, check_budget)
        for suite in state.suites:
            suite["check"] = checks.results.get(suite["key"])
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

    now = _now()
    identities = {}
    reboot, reboot_truncated = _reboot(state.kernel, now, identities)
    # Its own budget: a long check run must not time the journal read out.
    journal, journal_truncated = _journal_errors(
        _Reader(), journal_readable, now, identities
    )
    if dpkg_log is None:
        dpkg_log = dpkg_events.DpkgLog()
    events, events_truncated = dpkg_log.read(now, _path(DPKG_LOG), _path(LOCALTIME))
    truncated = {
        "suites": state.suites_truncated,
        "components": state.components_truncated,
        "targets_without_index": state.targets_truncated,
        "held": state.held_truncated,
        "reboot_pkgs": reboot_truncated,
        "dpkg_events": events_truncated,
    }
    payload = {
        "status": "ok",
        "suites": state.suites,
        "targets_without_index": state.targets_without_index,
        "unreadable_sources": state.unreadable_sources,
        "checks": checks_block,
        "periodic": _periodic(settings, now, identities),
        "held": state.held,
        "reboot": reboot,
        "tz": _timezone(),
        "policy": _with_hash(state.policy),
        "upgrade": _with_hash(state.upgrade),
        "dpkg_events": events,
    }
    if journal is not _ABSENT:
        payload["journal_errors"] = journal
        truncated["journal_errors"] = journal_truncated
    payload["truncated"] = truncated
    digest = payload_hash(payload, identities)
    return {"hash": digest, **payload}


def unchanged_sections(payload, config):
    """The payload with each step 2 section the server already stores (its
    hash equals the config's top-level apt_policy_hash / apt_upgrade_hash)
    sent as {hash, unchanged: true}: never omitted, which would read as an
    agent that predates the section."""
    message = dict(payload)
    for name, config_key in SECTIONS.items():
        section = message.get(name)
        stored = config.get(config_key)
        if isinstance(section, dict) and stored and section["hash"] == stored:
            message[name] = {"hash": section["hash"], "unchanged": True}
    return message


def sections_stored(payload, config):
    """False when the server names a step 2 section it stores with another
    hash than the payload's: the payload hash covers a section by its hash
    only, so such a section must come back whole, never be skipped by the
    payload-wide unchanged. An absent key is a server that stores no section
    (one that predates them): it does not hold the payload back."""
    for name, config_key in SECTIONS.items():
        section = payload.get(name)
        stored = config.get(config_key)
        if isinstance(section, dict) and stored and section["hash"] != stored:
            return False
    return True


def _sleep(seconds):
    time.sleep(seconds)
    return False


def dry_run_payload(journal_readable):
    """--dry-run: one read, printed with the tick's data. It runs in the
    tick, so its checks get DRY_RUN_CHECK_BUDGET and a lock is not waited for.
    Its dpkg_events are the last transactions of the last 7 days, the cursor
    neither read nor written."""
    if not apt_available():
        return {"status": "unavailable"}
    return collect_apt_state(
        RepositoryChecks(),
        journal_readable,
        sleep=lambda _seconds: False,
        check_budget=DRY_RUN_CHECK_BUDGET,
        dpkg_log=dpkg_events.DpkgLog(newest=True),
    )


# --- The worker ---------------------------------------------------------------


class AptStateWorker(Thread):
    """Reads the apt state hourly off the collection loop and POSTs it.

    The agent loop calls update() every tick with the current config; the
    worker idles until the config carries `apt`. A daemon thread: a read
    stuck in a command is bounded by its timeouts, and shutdown never waits
    for more than the agent's bounded join.
    """

    def __init__(self, send_fn):
        super().__init__(name="apt-state", daemon=True)
        self._send = send_fn
        self._lock = Lock()
        self._config = {}
        self._journal_readable = False
        self._enabled = False
        self._wake = SignalFlag()
        self._stop_event = Event()
        self._next_run = 0.0
        # Counts the wakes that set _next_run to 0: one landing during a
        # cycle keeps the read it asked for (the cycle's own schedule would
        # otherwise overwrite it).
        self._wakes = 0
        self._checks = RepositoryChecks()
        self._unavailable_sent_at = None
        self._dpkg_log = dpkg_events.DpkgLog(
            os.path.join(config_dir(), dpkg_events.CURSOR_FILE)
        )

    def update(self, config, journal_readable):
        enabled = apt_requested(config)
        with self._lock:
            self._config = config
            self._journal_readable = bool(journal_readable)
            newly = enabled and not self._enabled
            self._enabled = enabled
            if newly:
                self._next_run = 0.0
                self._wakes += 1
        if newly:
            self._wake.set()

    def stop(self):
        self._stop_event.set()
        self._wake.set()

    def run(self):
        while not self._stop_event.is_set():
            with self._lock:
                enabled = self._enabled
                timeout = max(0.0, self._next_run - time.monotonic())
            self._wake.wait(timeout if enabled else None)
            self._wake.clear()
            if self._stop_event.is_set():
                break
            with self._lock:
                config = self._config
                journal_readable = self._journal_readable
                enabled = self._enabled
                due = time.monotonic() >= self._next_run
                wakes = self._wakes
            if not enabled or not due:
                continue
            ok = self.cycle(config, journal_readable)
            if not ok:
                interval = RETRY_INTERVAL
            elif self._draining():
                interval = DRAIN_INTERVAL
            else:
                interval = RUN_INTERVAL
            with self._lock:
                if self._wakes == wakes:
                    self._next_run = time.monotonic() + interval

    def message(self, config, journal_readable):
        """What this cycle posts, or None when there is nothing to post."""
        if not apt_available():
            sent = self._unavailable_sent_at
            if sent is not None and time.monotonic() - sent < UNAVAILABLE_INTERVAL:
                return None
            return {"status": "unavailable"}
        self._unavailable_sent_at = None
        payload = collect_apt_state(
            self._checks,
            journal_readable,
            sleep=self._stop_event.wait,
            dpkg_log=self._dpkg_log,
        )
        with self._lock:
            enabled = self._enabled
        if self._stop_event.is_set() or not enabled:
            # Stopped mid-read (the lock wait returns early), or the host was
            # switched off meanwhile: post nothing.
            return None
        if payload["status"] != "ok":
            log(f"apt_state: read failed: {payload['reason']}", "error")
            return payload
        # Never the unchanged ping while dpkg events are pending: the payload
        # stored under that hash may have carried them to a server that did
        # not store them (one that predates them), and an acknowledgment of
        # the ping would move the cursor past them.
        if (
            payload["hash"] == config.get("apt_state_hash")
            and sections_stored(payload, config)
            and not payload.get("dpkg_events")
        ):
            return {"hash": payload["hash"], "unchanged": True}
        return unchanged_sections(payload, config)

    def cycle(self, config, journal_readable):
        """One read and its POST. True when nothing needs a sooner retry."""
        self._dpkg_log.more = False
        try:
            message = self.message(config, journal_readable)
        except Exception as e:
            log(f"apt_state: read failed: {type(e).__name__}: {log_safe(e)}", "error")
            return False
        if message is None:
            return True
        try:
            response = self._send(message)
        except Exception as e:
            log(f"apt_state: send failed: {type(e).__name__}: {log_safe(e)}", "error")
            return False
        if response is None:
            log("apt_state: send failed, will retry", "error")
            return False
        if message.get("status") == "unavailable":
            self._unavailable_sent_at = time.monotonic()
        self._acknowledge(message, response)
        return True

    def _draining(self):
        """True when the last acknowledged read was cut: the next one comes
        DRAIN_INTERVAL later."""
        return self._dpkg_log.more

    def _acknowledge(self, message, response):
        """The server answered message with response (a send that worked)."""
        if (
            "hash" in message
            and "manager" not in message
            and dpkg_events.acknowledged(response)
        ):
            # The server says it stored the dpkg events the payload carried
            # (an unchanged ping carries none): they are not sent again.
            # Any other answer ("ignored", or a server that predates them)
            # keeps the cursor, and they are read again under their keys.
            # A message naming a manager is another reader's: it carried no
            # dpkg event.
            self._dpkg_log.commit()
