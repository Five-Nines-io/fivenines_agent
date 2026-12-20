"""yum 3 package state: repositories and reboot only (YUM.1,
fivenines_server#3246, epic #3245).

The owner's "minimal read" (2026-12-18, Q1): Amazon Linux 2, RHEL 7 and
CentOS 7 (and so Oracle Linux 7 and Scientific Linux 7) show whether their
repositories still bring updates and whether the instance waits for a reboot;
no pending list, no vulnerabilities, no change history. The design is the
server repo's docs/designs/package-updates-rpm.md, section "yum 3:
repositories and reboot only" and decisions Y1 to Y54; everything it does not
say is dnf's rule (dnf_state), unchanged.

Read as the unprivileged agent user, never root (a root yum run takes yum's
lock, and one that fails deletes every repository's cookie), never sudo,
never the network for the read itself: ONE yum command,

    yum -C -d 0 --setopt=usercache=0 '--setopt=*.skip_if_unavailable=1'
        repolist -v enabled

under LC_ALL=C TZ=UTC (the Banner runs the same, Y39): `-C` reads the system
cache only, `usercache=0` writes no /var/tmp copy, the per-repository skip
keeps a repository without a cache from failing the read (the global form
does not apply on yum 3.4.3). Beside it: yum.conf and the .repo files (the
enabled list, since the listing drops a repository yum cannot read from its
cache), /etc/yum/vars, the cache files by stat (Y5: the cookie is yum's
confirmation, never repomd.xml's mtime, which is the source's
Last-Modified), and rpm for the reboot (Y12) and the .repo files' owners.

A repository is its id, its scrubbed name (E13), its host and dnf_state's key
(E16, Y6: the word "dnf" in the key is the rpm family's, not the manager's),
from its source as the configuration names it with yum's variables expanded,
one expansion that also gives the payload's releasever and basearch (Y21).

The contract is tests/fixtures/yum_state_contract_payload.json.
"""

import math
import os
import re
import shutil
import stat
import time
from urllib.parse import urljoin, urlsplit, urlunsplit

from fivenines_agent import apt_state, dnf_state
from fivenines_agent.cli import VERSION
from fivenines_agent.debug import log
from fivenines_agent.scrub import log_safe
from fivenines_agent.subprocess_utils import get_clean_env

MANAGER = "yum"

# --- Bounds (dnf's) -----------------------------------------------------------

MAX_REPOSITORIES = dnf_state.MAX_REPOSITORIES
MAX_REBOOT_PKGS = dnf_state.MAX_REBOOT_PKGS
# The listing's --disablerepo ids, one argv element each (P1).
MAX_DISABLED = 512
NAME_MAX = dnf_state.NAME_MAX
CONFIG_MAX_BYTES = dnf_state.CONFIG_MAX_BYTES
# A yum variable file: yum reads its first line whole; one longer than this
# is not read (its value is unknown).
VARIABLE_MAX_BYTES = 4096
# The first processor's vendor_id is in the first lines of /proc/cpuinfo.
CPUINFO_READ_BYTES = 64 * 1024
PROC_CPUINFO = "/proc/cpuinfo"
REPOMD_READ_BYTES = 64 * 1024

# --- Host paths (through dnf_state._path, so tests can root them elsewhere) ---

YUM_CONF = "/etc/yum.conf"
YUM_REPOSDIRS = ("/etc/yum.repos.d", "/etc/yum/repos.d")
YUM_VARSDIR = "/etc/yum/vars"
YUM_CACHEDIR = "/var/cache/yum/$basearch/$releasever"
YUM_PERSISTDIR = "/var/lib/yum"
SUBMAN_PLUGIN_CONF = "/etc/yum/pluginconf.d/subscription-manager.conf"
BOOT_KERNEL_PREFIX = "/boot/vmlinuz-"
PROC_STAT = dnf_state.PROC_STAT

# The releases the yum reader runs on: the server's set (Y34, `runs_on?`),
# by os-release ID alone.
RUNS_ON_AMZN = ("2",)
RUNS_ON_EL = ("rhel", "centos", "ol", "scientific")
RUNS_ON_EL_MAJOR = 7

# yum-utils' needs-restarting -r (1.1.31): REBOOTPKGS, each installed after
# /proc/stat's btime (Y12; read in the CentOS 7 image's own needs-restarting).
REBOOT_PACKAGES = (
    "kernel",
    "kernel-rt",
    "glibc",
    "linux-firmware",
    "systemd",
    "udev",
    "openssl-libs",
    "gnutls",
    "dbus",
)

# yum's own variables a repository id is suffixed with in the listing
# (yumRepo.ui_id: `/<value>` for each the repository's URL names).
UI_REPOID_VARS = ("releasever", "basearch")

# A repository id yum accepts (getReposFromConfigFile: "Bad id for repo"
# otherwise); within 200 characters it may be passed on a command line.
_REPO_ID_CHARS = re.compile(r"[A-Za-z0-9_.:-]+")
_REPO_ID = re.compile(r"[A-Za-z0-9_.:-]{1,200}")
# Sections of a configuration file yum never reads as a repository.
_NOT_REPOSITORIES = ("main", "installed")


def _path(path):
    return dnf_state._path(path)


class YumStateError(dnf_state.DnfStateError):
    """A read that cannot be trusted: {status: error, reason, manager}."""


def yum_requested(config):
    """True when the server reads yum payloads (top-level `yum` key, Y2)."""
    return isinstance(config, dict) and bool(config.get("yum"))


requested = yum_requested


def runs_on(osr):
    """True on a release the yum reader reads (Y34): Amazon Linux 2, or RHEL,
    CentOS, Oracle Linux or Scientific Linux 7, by ID alone (a derivative
    known only by ID_LIKE, and EL 6 or older, keep DNF.3's daily
    unavailable)."""
    if not isinstance(osr, dict):
        return False
    ident = osr.get("ID", "").lower()
    version = osr.get("VERSION_ID", "")
    if ident == "amzn":
        return version in RUNS_ON_AMZN
    if ident in RUNS_ON_EL:
        return dnf_state._major(version) == RUNS_ON_EL_MAJOR
    return False


def _which(name):
    return shutil.which(name, path=get_clean_env().get("PATH"))


def choice(osr):
    """What package_state does on a yum release under `yum`, from the
    os-release detection read (one read for both): None off the reader's
    set; ("unavailable", {manager, reason}) as root or without yum (Y20);
    ("yum", 3) to read."""
    if not runs_on(osr):
        return None
    if dnf_state._euid() == 0:
        return ("unavailable", {"manager": MANAGER, "reason": "root"})
    if not _which("yum"):
        return ("unavailable", {"manager": MANAGER, "reason": "not_found"})
    return (MANAGER, 3)


def naming(_version=None):
    """What every yum message carries beside its body (E26): no version
    field, yum 3 is the only yum."""
    return {"manager": MANAGER}


# --- yum's configuration ------------------------------------------------------


# A variable file yum (as root) reads and the agent cannot.
_UNREADABLE = object()


def _read_variable(path):
    """A yum variable file as yum 3 reads it (config._read_yumvars): its
    first line without its newline; None when yum skips it (a link, a
    directory); _UNREADABLE when the agent cannot read its first line."""
    try:
        mode = os.lstat(path).st_mode
    except OSError:
        return _UNREADABLE
    if stat.S_ISLNK(mode) or stat.S_ISDIR(mode):
        return None
    data = apt_state._read_file(path, VARIABLE_MAX_BYTES + 1)
    if data is None:
        return _UNREADABLE
    line, newline, _rest = data.partition(b"\n")
    if not newline and len(data) > VARIABLE_MAX_BYTES:
        return _UNREADABLE
    return line.decode("utf-8", "replace")


def _variables():
    """({name: value} of /etc/yum/vars, the names the agent cannot read);
    None when the directory exists but cannot be listed (every value is then
    unknown)."""
    directory = _path(YUM_VARSDIR)
    try:
        names = sorted(os.listdir(directory))
    except FileNotFoundError:
        return {}, set()
    except OSError:
        return None
    values = {}
    unreadable = set()
    for name in names:
        value = _read_variable(os.path.join(directory, name))
        if value is _UNREADABLE:
            unreadable.add(name)
        elif value is not None:
            values[name] = value
    return values, unreadable


def _canon_arch():
    """yum's $arch (rpmUtils.arch.getCanonArch): on x86_64, ia32e for a
    GenuineIntel and amd64 for an AMD vendor_id in /proc/cpuinfo, else the
    machine; _UNREADABLE when /proc/cpuinfo cannot be read."""
    machine = dnf_state._machine()
    if machine != "x86_64":
        return machine
    data = apt_state._read_file(_path(PROC_CPUINFO), CPUINFO_READ_BYTES)
    if data is None:
        return _UNREADABLE
    for line in data.decode("ascii", "replace").splitlines():
        if line.startswith("vendor_id"):
            vendor = line.partition(":")[2]
            if "Authentic AMD" in vendor or "AuthenticAMD" in vendor:
                return "amd64"
            if "GenuineIntel" in vendor:
                return "ia32e"
            return machine
    return machine


_VARIABLE = re.compile(r"\$(\w+)")


def expand(raw, variables):
    """yum's parser.varReplace: `$name` (lowercased) replaced by its value,
    an unknown one kept as written."""
    if raw is None:
        return None
    return _VARIABLE.sub(lambda m: variables.get(m.group(1).lower(), m.group(0)), raw)


def named_variables(raw):
    return {m.group(1).lower() for m in _VARIABLE.finditer(raw or "")}


def parse_seconds(raw, default):
    """yum's SecondsOption: an integer number of seconds, or a number with a
    d/h/m/s unit; -1 and `never` mean never (-1). None for a value yum
    rejects."""
    if raw is None:
        return default
    text = raw.strip()
    if text in ("-1", "never"):
        return -1
    if not text:
        return None
    mult = 1
    if text[-1].isalpha():
        mult = {"d": 86400, "h": 3600, "m": 60, "s": 1}.get(text[-1].lower())
        text = text[:-1]
        if mult is None:
            return None
    try:
        value = float(text)
    except ValueError:
        return None
    # yum raises on a negative one, and int() of `inf`/`nan` (`infs`), or
    # of a product past a float (`1e308d`).
    seconds = value * mult
    if not math.isfinite(seconds) or value < 0:
        return None
    return int(seconds)


def _urls(raw):
    """A yum URL list option: split on whitespace and commas."""
    return [u for u in re.split(r"[\s,]+", raw or "") if u]


class _RepoFile:
    def __init__(self, path, sections, mtime):
        self.path = path
        self.sections = sections
        self.mtime = mtime


def _reposdirs(main):
    raw = main.get("reposdir")
    if raw:
        return [d for d in re.split(r"[\s,]+", raw) if d]
    return list(YUM_REPOSDIRS)


def _repo_files(main):
    """([_RepoFile] in yum's order, cut): every .repo file of the reposdir;
    cut when a directory exists but cannot be listed, or a file cannot be
    read or parsed by the agent's user (Y40: yum, run as that user, would
    miss it too, so the list may lack repositories root's yum reads)."""
    files = []
    cut = False
    for directory in _reposdirs(main):
        try:
            names = sorted(os.listdir(_path(directory)))
        except FileNotFoundError:
            continue
        except OSError:
            cut = True
            continue
        for name in names:
            # yum's glob('*.repo') skips a hidden name.
            if not name.endswith(".repo") or name.startswith("."):
                continue
            path = os.path.join(directory, name)
            sections = dnf_state._ini_or_none(path)
            st = apt_state._stat(_path(path))
            if sections is None or st is None:
                cut = True
                continue
            files.append(_RepoFile(path, sections, st.st_mtime))
    return files, cut


class _Configured:
    """One enabled repository as its .repo file names it: its options as
    yum reads them (every line expanded) and as written (the raw source
    tells which variables it names)."""

    def __init__(self, repo_id, section, raw, repo_file):
        self.id = repo_id
        self.section = section
        self.raw = raw
        self.file = repo_file


def configured_repositories(files, variables, main):
    """{id: _Configured} of the enabled sections, the first file in yum's
    order (yum.conf, then the reposdir's) winning a duplicate id; yum reads
    no repository from a section `main` or `installed`, nor from one whose
    id holds a character outside its charset. yum reads each file through
    ConfigPreProcessor with its variables, so every line, section names and
    values alike, is expanded first."""
    repos = {}
    seen = set()
    main_enabled = dnf_state._flag(main.get("enabled"), True)
    for repo_file in files:
        for section, options in repo_file.sections.items():
            repo_id = expand(section, variables)
            if (
                repo_id in _NOT_REPOSITORIES
                or not _REPO_ID_CHARS.fullmatch(repo_id)
                or repo_id in seen
            ):
                # yum keeps an id's first definition, enabled or not.
                continue
            seen.add(repo_id)
            expanded = {k: expand(v, variables) for k, v in options.items()}
            if dnf_state._flag(expanded.get("enabled"), main_enabled):
                repos[repo_id] = _Configured(repo_id, expanded, options, repo_file)
    return repos


# --- The listing --------------------------------------------------------------

LISTING_ARGV = (
    "yum",
    "-C",
    "-d",
    "0",
    "--setopt=usercache=0",
    "--setopt=*.skip_if_unavailable=1",
    "repolist",
    "-v",
    "enabled",
)

_FIELD = re.compile(r"^(Repo-[A-Za-z-]+)\s*:\s?(.*)$")
# fmtKeyValFill's wrapped value: the label's width of spaces, then ": ".
_CONTINUATION = re.compile(r"^\s+:\s?(.*)$")
_TOTAL = re.compile(r"^repolist: [\d,]+$")
# yum's ovl plugin (containers only) on every non-root read: two lines, the
# second naming the rpm database file it could not copy up (probe 19,
# measured again by YUM.1 on five images).
_OVL_FIRST = "ovl: Error while doing RPMdb copy-up:"
_OVL_SECOND = re.compile(r"^\[Errno 13\] Permission denied: '/var/lib/rpm/[^'/]+'$")


def listing_argv(disabled=()):
    """The listing's argv; `disabled`: repository ids passed as
    --disablerepo (none on a host whose cache directories all exist)."""
    argv = list(LISTING_ARGV)
    head = argv[:-3]
    return head + [f"--disablerepo={i}" for i in disabled] + argv[-3:]


def parse_listing(text):
    """`repolist -v enabled`'s repository blocks, in order: [{field: value}]
    (the first value of a field kept, a wrapped value joined). What comes
    before the first Repo-id is yum's header (plugins, timings, notes): a
    `Repo-` field there is parse_failed, a shape never seen."""
    blocks = []
    current = None
    last = None
    for line in text.splitlines():
        match = _FIELD.match(line)
        if match:
            name, value = match.group(1), match.group(2).strip()
            if name == "Repo-id":
                current = {}
                blocks.append(current)
            elif current is None:
                raise YumStateError("parse_failed")
            if name not in current:
                current[name] = value
                last = name
            else:
                last = None
            continue
        if current is None:
            continue
        wrapped = _CONTINUATION.match(line)
        if wrapped and last is not None:
            current[last] = f"{current[last]} {wrapped.group(1).strip()}".strip()
            continue
        # An indented sub-field (Filter, Updated), a blank line, the total.
        last = None
    return blocks


def stderr_unknown(text):
    """True when yum wrote a stderr line the reader does not know (Y40): the
    listing may then lack a repository (a .repo file yum could not parse
    prints its error and goes on). The ovl plugin's two lines are known."""
    lines = [line.rstrip() for line in text.splitlines() if line.strip()]
    i = 0
    while i < len(lines):
        if (
            lines[i] == _OVL_FIRST
            and i + 1 < len(lines)
            and _OVL_SECOND.match(lines[i + 1])
        ):
            log(
                "yum_state: yum's ovl plugin could not copy the rpm database up",
                "debug",
            )
            i += 2
            continue
        return True
    return False


class _Listed:
    """One repository of the listing: its id without the ui_id suffix."""

    def __init__(self, block):
        ui_id = block.get("Repo-id") or ""
        self.id, _sep, suffix = ui_id.partition("/")
        self.suffix = suffix.split("/") if suffix else []
        self.name = block.get("Repo-name")
        self.metalink = block.get("Repo-metalink") or None
        self.mirrorlist = block.get("Repo-mirrors") or None
        raw = block.get("Repo-baseurl") or ""
        self.baseurls = [
            u.strip()
            for u in re.sub(r" \(\d+ more\)$", "", raw).split(", ")
            if u.strip()
        ]
        self.expire, _last = dnf_state._dnf4_expire(block.get("Repo-expire"))


def read_listing(reader, disabled=()):
    """({id: _Listed}, stderr unknown). Exit non-zero: yum_failed; a
    listing without its closing `repolist: N` line (cut short, never one
    yum printed whole): parse_failed."""
    rc, stdout, stderr = reader.run(listing_argv(disabled))
    if rc != 0:
        raise YumStateError("yum_failed")
    if not any(_TOTAL.match(line) for line in stdout.splitlines()):
        raise YumStateError("parse_failed")
    listed = {}
    for block in parse_listing(stdout):
        repo = _Listed(block)
        if not repo.id:
            raise YumStateError("parse_failed")
        listed.setdefault(repo.id, repo)
    return listed, stderr_unknown(stderr)


# --- The consistent read ------------------------------------------------------


def _machine_basearch():
    """yum's basearch of the machine (rpmUtils.arch.getBaseArch): the agent
    ships for x86_64 and aarch64 only, each its own basearch."""
    machine = dnf_state._machine()
    return machine if machine in ("x86_64", "aarch64") else None


def _read_uuid(main):
    """yum's $uuid (misc.get_uuid: the persistdir's uuid file, whole), None
    when it is not there (yum would make one up for this run only),
    _UNREADABLE when it is there and the agent cannot read it (root's yum
    can: a name using it is unknown)."""
    persistdir = main.get("persistdir") or YUM_PERSISTDIR
    path = _path(os.path.join(persistdir, "uuid"))
    data = dnf_state._read_file(path, dnf_state.SMALL_FILE_MAX_BYTES)
    if data is None:
        return None if dnf_state._absent(path) else _UNREADABLE
    return data.decode("utf-8", "replace")


class _Expansion:
    """yum's variables (config.readMainConfig): the /etc/yum/vars files
    preferred over the built-ins basearch, arch, releasever and uuid."""

    def __init__(self, main, provided):
        variables = _variables()
        self.vars_readable = variables is not None
        files, unreadable = variables or ({}, set())
        self.files = dict(files)
        # The names whose value yum knows and the agent cannot read (O4).
        self.unreadable = set(unreadable)
        self.mtimes = {}
        for name in self.files:
            st = apt_state._stat(_path(os.path.join(YUM_VARSDIR, name)))
            if st is not None:
                self.mtimes[name] = st.st_mtime
        values = dict(self.files)
        builtins = {
            "basearch": _machine_basearch(),
            "arch": _canon_arch(),
            "releasever": provided,
            "uuid": _read_uuid(main),
        }
        for name, value in builtins.items():
            if value is _UNREADABLE:
                if name not in values:
                    self.unreadable.add(name)
            elif value is not None:
                values.setdefault(name, value)
        self.values = values

    @property
    def releasever(self):
        return self.values.get("releasever")

    @property
    def basearch(self):
        return self.values.get("basearch")

    def expand(self, raw):
        return expand(raw, self.values)

    def uncertain(self, text):
        """True when text names a variable the agent cannot read: any
        variable when /etc/yum/vars cannot be listed (any name may be a file
        yum reads, the built-ins too)."""
        names = named_variables(text)
        if not self.vars_readable:
            return bool(names)
        return bool(names & self.unreadable)

    def config_time(self, file_mtime, raw):
        """When the repository's configuration last changed (Y22): the newest
        mtime of its .repo file and of the variable files its source names;
        None when a variable it names may be a file the agent cannot see."""
        times = [file_mtime]
        for name in named_variables(raw):
            if not self.vars_readable or name in self.unreadable:
                return None
            if name in self.mtimes:
                times.append(self.mtimes[name])
        return (
            max(t for t in times if t is not None) if file_mtime is not None else None
        )


class _State:
    def __init__(self):
        self.main = {}
        self.conf_readable = False
        self.conf_absent = False
        self.conf_mtime = None
        self.expansion = None
        self.files = []
        self.cut = False
        self.configured = {}
        self.cache_dir = None
        self.cache_known = True
        self.listed = {}
        self.unknown_stderr = False
        self.packages = None
        self.owners = {}
        self.container = None
        self.kernel_release = None
        self.kernel_owner = None
        self.repos = []


def _missing_cache(cache_dir, repo_id):
    """True when yum, run as the agent's user, would have to create the
    repository's cache directories (yumRepo.dirSetup: <id>, <id>/gen,
    <id>/packages), which fails the whole listing: only ENOENT counts, any
    other answer leaves yum to decide."""
    base = os.path.join(_path(cache_dir), repo_id)
    for path in (base, os.path.join(base, "gen"), os.path.join(base, "packages")):
        try:
            os.lstat(path)
        except FileNotFoundError:
            return True
        except OSError:
            return False
    return False


def _watched(main, expansion):
    """(the cache directory, the configuration directories) the snapshots
    compare."""
    cache_dir = expansion.expand(main.get("cachedir") or YUM_CACHEDIR)
    return cache_dir, tuple(_reposdirs(main) + [YUM_VARSDIR])


def _snapshot(watched):
    cache_dir, dirs = watched
    state = dnf_state._snapshot(cache_dir, dirs)
    state.append((YUM_CONF, dnf_state._file_identity(YUM_CONF)))
    return state


def _read_once(reader, provided):
    state = _State()
    conf = dnf_state._ini_or_none(YUM_CONF)
    state.conf_readable = conf is not None
    state.main = (conf or {}).get("main", {})
    st = apt_state._stat(_path(YUM_CONF))
    state.conf_mtime = None if st is None else st.st_mtime
    state.expansion = _Expansion(state.main, provided)
    state.files, state.cut = _repo_files(state.main)
    state.conf_absent = conf is None and dnf_state._absent(_path(YUM_CONF))
    if conf is None and not state.conf_absent:
        # O6: yum.conf there but not read (unreadable, over its limit, not
        # parsed): its own repositories, its reposdir and its cachedir are
        # unknown. A missing one is yum's defaults.
        state.cut = True
    if conf is not None:
        # yum reads yum.conf's own repository sections before the reposdir
        # (getReposFromConfig): its definition of an id wins.
        state.files.insert(0, _RepoFile(YUM_CONF, conf, state.conf_mtime))
    state.configured = configured_repositories(
        state.files, state.expansion.values, state.main
    )
    # The cache directory naming a variable the agent cannot read is a
    # guess (a built-in stands in for a vars file root's yum reads), and so
    # is the default one when yum.conf is there but not read: no cache
    # evidence for any repository.
    state.cache_known = (
        conf is not None or state.conf_absent
    ) and not state.expansion.uncertain(state.main.get("cachedir") or YUM_CACHEDIR)
    # A variable yum reads and the agent cannot, named in a configuration
    # line, may hide or rename a repository (O4, and $arch without
    # /proc/cpuinfo): the list is cut.
    state.cut = state.cut or _names_unreadable(state)
    state.cache_dir, _dirs = _watched(state.main, state.expansion)
    if state.expansion.releasever is None and _names_releasever(state):
        # yum, as root, reads system-release(releasever) from rpm; the
        # agent's query failed: a literal $releasever would disable every
        # repository and change every key.
        raise YumStateError("command_failed")
    # P1's bound protects the argv, not the rows: every cacheless id of
    # yum's charset, at most MAX_DISABLED by id; one past them stays enabled
    # (yum then fails: yum_failed, an error, never a short list). The argv
    # keeps the expanded directory even when it is a guess: only the cache
    # evidence is withheld then (cache_known).
    disabled = [
        repo_id
        for repo_id in sorted(state.configured)
        if _REPO_ID.fullmatch(repo_id) and _missing_cache(state.cache_dir, repo_id)
    ][:MAX_DISABLED]
    state.listed, state.unknown_stderr = read_listing(reader, disabled)
    stdout = reader.optional(["rpm", "-qa", "--qf", dnf_state.RPM_QA_QF])
    state.packages = None if stdout is None else dnf_state.parse_rpm_qa(stdout)
    shown = _shown_ids(state)
    # yum.conf belongs to yum, no release package: a repository it defines
    # names none, as a listing-only one.
    state.owners = dnf_state._release_packages(
        reader,
        [
            state.configured[i].file.path
            for i in shown
            if i in state.configured and state.configured[i].file.path != YUM_CONF
        ],
    )
    state.container = apt_state._container()
    if not state.container:
        state.kernel_release = apt_state._running_release()
        state.kernel_owner = dnf_state._owner(
            reader, f"{BOOT_KERNEL_PREFIX}{state.kernel_release}"
        )
    # The cache evidence too, before the second snapshot: a yum run between
    # the listing and the cache reads moves it.
    state.repos = [_repository(i, state) for i in _shown_ids(state)]
    return state


def _names_unreadable(state):
    """True when the cache directory, a section name or a value of yum's
    configuration files names a variable the agent cannot read: any
    variable when /etc/yum/vars cannot be listed (any name may be a file
    yum reads, the built-ins too)."""
    if not state.cache_known:
        return True
    for repo_file in state.files:
        for section, options in repo_file.sections.items():
            for text in [section, *options.values()]:
                if state.expansion.uncertain(text):
                    return True
    return False


def _names_releasever(state):
    """True when the cache directory, an enabled repository's source or a
    section name as written names $releasever (a section whose id it names
    fails yum's charset unexpanded and would be dropped unseen)."""
    raws = (
        [state.main.get("cachedir") or YUM_CACHEDIR]
        + [_source_of(c.raw)[3] for c in state.configured.values()]
        + [section for f in state.files for section in f.sections]
    )
    return any("releasever" in named_variables(raw) for raw in raws)


def _all_ids(state):
    return sorted(set(state.configured) | set(state.listed))


def _shown_ids(state):
    """The repositories the payload carries: the first MAX_REPOSITORIES by
    id."""
    return _all_ids(state)[:MAX_REPOSITORIES]


def _consistent_read(reader):
    """The read between two snapshots of the rpm database, yum's cache and
    its configuration files; one retry, then busy. The cache directory
    depends on releasever, read first so the first snapshot watches it; a
    read naming another one costs one more read, not the retry."""
    provided = dnf_state._system_release(reader)[2]
    guessed = True
    moves = 0
    while True:
        conf = dnf_state._ini_or_none(YUM_CONF)
        main = (conf or {}).get("main", {})
        watched = _watched(main, _Expansion(main, provided))
        before = _snapshot(watched)
        provided = dnf_state._system_release(reader)[2]
        state = _read_once(reader, provided)
        now_watched = _watched(state.main, state.expansion)
        if now_watched != watched and guessed:
            guessed = False
            continue
        guessed = False
        if _snapshot(watched) == before and now_watched == watched:
            return state
        moves += 1
        if moves == 2:
            raise YumStateError("busy")


# --- The repository rows ------------------------------------------------------


def _ctime(_path_, st):
    """A file's ctime (replay fixtures carry the recorded one: a test cannot
    set it)."""
    return st.st_ctime


def _regular(path):
    st = apt_state._stat(path)
    return st if st is not None and stat.S_ISREG(st.st_mode) else None


class _Repo(dnf_state._Repo):
    """One repository of the payload: its configured or listed source,
    expanded, and its cache as Y5, Y22 and Y35 read it."""

    def __init__(self, repo_id, name):
        super().__init__(repo_id, name)
        # The raw source (variables unexpanded) and the configuration time.
        self.raw_source = None
        self.config_time = None
        self.listed = False
        self.cookie_mtime = None


def _source_of(options):
    """(metalink, mirrorlist, [baseurl], the raw source) of a .repo section,
    unexpanded: the metalink, else the mirror list, else the first base URL
    (E16's order; yumRepo.ui_id reads them in the same order)."""
    metalink = (options.get("metalink") or "").strip() or None
    mirrorlist = (options.get("mirrorlist") or "").strip() or None
    baseurls = _urls(options.get("baseurl"))
    raw = metalink or mirrorlist or (baseurls[0] if baseurls else None)
    return metalink, mirrorlist, baseurls, raw


def _ui_suffix(options, expansion):
    """The ui_id suffix yum lists the repository with: the value of each of
    releasever and basearch its metalink, else mirror list, else base URL
    option names."""
    raw = (
        options.get("metalink")
        or options.get("mirrorlist")
        or options.get("baseurl")
        or ""
    )
    return [str(expansion.values.get(v)) for v in UI_REPOID_VARS if "$" + v in raw]


def _repository(repo_id, state):
    conf = state.configured.get(repo_id)
    listed = state.listed.get(repo_id)
    expansion = state.expansion
    if conf is not None:
        repo = _Repo(repo_id, conf.section.get("name"))
        repo.metalink, repo.mirrorlist, repo.baseurls, _source = _source_of(
            conf.section
        )
        raw = _source_of(conf.raw)[3]
        repo.raw_source = raw
        repo.file = conf.file.path
        repo.config_time = expansion.config_time(conf.file.mtime, raw)
        if listed is not None and listed.suffix != _ui_suffix(conf.raw, expansion):
            log(
                f"yum_state: yum lists {log_safe(repo_id)} with another "
                "releasever or basearch than the agent expands",
                "info",
            )
        expire = conf.section.get("metadata_expire", state.main.get("metadata_expire"))
        repo.expire = parse_seconds(expire, 6 * 3600)
    else:
        # A repository yum lists and no .repo file names (a plugin's): its
        # source as listed (already expanded), its configuration yum.conf.
        repo = _Repo(repo_id, listed.name)
        repo.metalink = listed.metalink
        repo.mirrorlist = listed.mirrorlist
        repo.baseurls = (
            list(listed.baseurls)
            if not listed.metalink and not listed.mirrorlist
            else []
        )
        repo.config_time = state.conf_mtime
    if listed is not None:
        repo.listed = True
        if listed.name:
            # yum's own words for the name, wrapped lines joined.
            repo.name = listed.name
        repo.expire = listed.expire if listed.expire is not None else repo.expire
    if state.cache_known:
        _read_cache(repo, state.cache_dir)
    return repo


def _read_cache(repo, cache_dir):
    """The cache as its source's (Y22, Y35): the cookie counts when its
    mtime is newer than the configuration; repomd.xml when its ctime (the
    download: urlgrabber sets its mtime to the source's Last-Modified) is
    newer, or the cookie counts. A cache neither proves is sent with no
    metadata and no cookie. A heuristic: a ctime change with no fetch (a
    chown, a relabel) makes an old source's metadata count for a new one
    until yum's next root run."""
    directory = os.path.join(_path(cache_dir), repo.id)
    since = repo.config_time
    cookie = _regular(os.path.join(directory, "cachecookie"))
    cookie_counts = cookie is not None and since is not None and cookie.st_mtime > since
    if cookie_counts:
        repo.cookie_mtime = cookie.st_mtime
        repo.confirmed = cookie.st_mtime
    repomd_path = os.path.join(directory, "repomd.xml")
    repomd = _regular(repomd_path)
    counts = (
        repomd is not None
        and since is not None
        and (cookie_counts or _ctime(repomd_path, repomd) > since)
    )
    if counts and repo.listed:
        data = apt_state._read_file(repomd_path, REPOMD_READ_BYTES)
        if data is not None:
            repo.date = dnf_state.parse_repomd(data.decode("utf-8", "replace"))
    repo.has_metadata = repo.date is not None


def _plugins(state):
    """yum.conf [main] `plugins` (StartupConf, BoolOption(False)): yum loads
    no plugin without it; None when yum.conf is there but not read (as the
    consistent read found it). A pluginconfpath other than the default is
    not followed (a stated limit)."""
    if not state.conf_readable and not state.conf_absent:
        return None
    return dnf_state._flag(state.main.get("plugins"), False)


def _client_certificate(config, repo):
    if not config.known(repo.id):
        return None
    return bool(dnf_state._option(config, repo, "sslclientcert"))


def _repository_row(repo, config, owners, releasever, now, identities):
    """A row with the wire keys Rpm::StateFields reads (Y48); never `loaded`
    (it proves a bare 0, and yum has no pending list)."""
    key = dnf_state.repository_key(repo.id, repo.source or "")
    split = dnf_state._split(repo.source)
    identities.setdefault("repositories", {})[key] = [repo.date, repo.cookie_mtime]
    return {
        "key": key,
        "id": dnf_state._scrub(repo.id),
        "name": dnf_state.repository_name(repo.name, repo.id),
        "host": dnf_state.repository_host(repo.source),
        "scheme": dnf_state._scrub(
            (split.scheme.lower() if split is not None else "") or None, NAME_MAX
        ),
        "url_kind": repo.url_kind,
        "release_package": owners.get(repo.file),
        "releasever": dnf_state._scrub(releasever, NAME_MAX),
        "has_metadata": repo.has_metadata,
        "date": dnf_state._iso(repo.date),
        "confirmed_age_s": (
            None if repo.confirmed is None else dnf_state._age(repo.confirmed, now)
        ),
        "metadata_expire_s": repo.expire,
        "client_certificate": _client_certificate(config, repo),
        "check": None,
    }


# --- The reboot (Y12) ---------------------------------------------------------


def _boot_time():
    """needs-restarting's boot time on yum (get_boot_time): /proc/stat's
    btime alone."""
    data = dnf_state._read_file(_path(PROC_STAT), CONFIG_MAX_BYTES)
    for line in (data or b"").decode("ascii", "replace").splitlines():
        if line.startswith("btime "):
            return dnf_state._int(line[6:])
    return None


def _reboot(state, boot, now, identities):
    """yum-utils' needs-restarting -r from rpm alone: a REBOOT_PACKAGES
    package installed after the boot; the running kernel by the package
    owning /boot/vmlinuz-<release> (EL7 and AL2 ship no
    /lib/modules/<release>/vmlinuz). None when rpm or the boot time cannot
    be read (Y49: a failed reboot read, nothing refused)."""
    packages = state.packages
    identities["boot_time"] = boot
    if not packages or boot is None:
        return None, False
    after = sorted(
        {
            (name, installed)
            for name, _arch, _evr, installed in packages
            if name in REBOOT_PACKAGES and installed > boot
        },
        key=lambda item: item[1],
    )
    names = sorted({name for name, _t in after})
    since = after[0][1] if after else None
    identities["reboot_since"] = since
    return (
        {
            "required": bool(after),
            "since_age_s": None if since is None else dnf_state._age(since, now),
            "pkgs": [dnf_state._scrub(n, NAME_MAX) for n in names[:MAX_REBOOT_PKGS]],
            "container": state.container,
            "kernel": (
                None
                if state.container
                else dnf_state._kernel(
                    state.kernel_release, state.kernel_owner, packages
                )
            ),
        },
        len(names) > MAX_REBOOT_PKGS,
    )


# --- Repository checks (A1, Y8) -----------------------------------------------


def check_targets(repos, rows, config, variables):
    """dnf's targets, with yum's mirror-list rule (Y8): a repository with a
    mirror list and no base URL is checked against that list fetched now
    over HTTPS, never against yum's cached mirrorlist.txt (Amazon Linux 2's
    names a snapshot: a check there compares the snapshot with itself)."""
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
            "variables": variables,
        }
        if row["client_certificate"]:
            target["detail"] = "client_certificate"
            targets.append(target)
            continue
        if repo.metalink:
            url, why = dnf_state._rebuilt(repo.metalink)
            kind = "metalink"
        elif repo.baseurls:
            url, kind, why = None, None, "no_url"
            for candidate in repo.baseurls:
                built, reason = dnf_state._rebuilt(
                    candidate.rstrip("/") + "/repodata/repomd.xml"
                )
                if built is not None:
                    url, kind, why = built, "repomd", None
                    break
                why = reason if why == "no_url" else why
        elif repo.mirrorlist:
            url, why = dnf_state._rebuilt(repo.mirrorlist)
            kind = "mirrorlist"
        else:
            url, kind, why = None, None, "no_url"
        proxy, skip = (
            dnf_state._proxy(config, repo)
            if config.known(repo.id)
            else (None, "config_unreadable")
        )
        skip = skip or dnf_state._not_checkable(config, repo)
        if why or skip:
            target["detail"] = why or skip
        else:
            target.update(
                url=url, kind=kind, proxy=proxy, verify=dnf_state._verify(config, repo)
            )
        targets.append(target)
    return targets


def _fetch_list(target, deadline, run_deadline):
    """The mirror list's body (text, whole, its size in bytes) fetched now,
    dnf's redirect rule (same host, HTTPS, no new query), or the check's
    failure (a dict)."""
    compared = target["compared"]
    headers = {"User-Agent": f"fivenines-agent/{VERSION} (yum repository check)"}
    url = target["url"]
    origin = apt_state._origin(urlsplit(url))
    for _hop in range(dnf_state.MAX_REDIRECTS + 1):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            if run_deadline is not None and run_deadline <= deadline:
                return dnf_state._check("skipped", compared=compared, reason="budget")
            return dnf_state._check("error", compared=compared, reason="timeout")
        try:
            status, response_headers, body, whole = apt_state._bounded_fetch(
                url,
                headers,
                target["proxy"],
                remaining,
                target["verify"],
                target["key"],
            )
        except apt_state.FetchStalled:
            return dnf_state._check("skipped", compared=compared, reason="stalled")
        except apt_state.CheckFailure as failure:
            if (
                failure.reason == "timeout"
                and run_deadline is not None
                and run_deadline <= deadline
            ):
                return dnf_state._check("skipped", compared=compared, reason="budget")
            return dnf_state._check("error", compared=compared, reason=failure.reason)
        if status in apt_state._REDIRECTS and response_headers.get("location"):
            following = urlsplit(urljoin(url, response_headers["location"]))
            if (
                following.scheme.lower() != "https"
                or following.username is not None
                or following.password is not None
                or apt_state._origin(following) != origin
                or (following.query and following.query != urlsplit(url).query)
            ):
                return dnf_state._check(
                    "error", status=status, compared=compared, reason="redirect"
                )
            url = urlunsplit(following._replace(fragment=""))
            continue
        if status != 200:
            return dnf_state._check("http_error", status=status, compared=compared)
        return body.decode("utf-8", "replace"), whole, len(body)
    return dnf_state._check("error", compared=compared, reason="redirect")


def _first_mirror(text, whole, variables):
    """The first HTTPS mirror's repomd.xml URL of a mirror list (yum's
    format: one URL a line, `#` comments; `$ARCH` read as `$basearch`, its
    variables expanded), None without one. A cut body's last line may be
    cut: it is not read."""
    lines = text.splitlines()
    if not whole and lines and not text.endswith("\n"):
        lines = lines[:-1]
    for line in lines:
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        mirror = expand(line.replace("$ARCH", "$basearch"), variables)
        url, _why = dnf_state._rebuilt(mirror.rstrip("/") + "/repodata/repomd.xml")
        if url is not None:
            return url
    return None


def check_repository(target, now, run_deadline=None):
    """One repository's check: dnf's for a metalink or a base URL; for a
    mirror list, the list fetched now, then its first HTTPS mirror's
    repomd.xml (Y8)."""
    if target["kind"] != "mirrorlist":
        return dnf_state.check_repository(target, now, run_deadline)
    deadline = time.monotonic() + dnf_state.CHECK_TIMEOUT
    if run_deadline is not None:
        deadline = min(deadline, run_deadline)
    fetched = _fetch_list(target, deadline, run_deadline)
    if isinstance(fetched, dict):
        return fetched
    text, whole, size = fetched
    url = _first_mirror(text, whole, target["variables"])
    if url is None:
        if not whole:
            if (
                size < apt_state.CHECK_READ_BYTES
                and run_deadline is not None
                and run_deadline <= deadline
            ):
                # The run's remainder cut it, not the repository (as dnf).
                return dnf_state._check(
                    "skipped", compared=target["compared"], reason="budget"
                )
            return dnf_state._check(
                "rejected", status=200, compared=target["compared"], reason="truncated"
            )
        return dnf_state._check(
            "skipped",
            compared=target["compared"],
            reason="not_checkable",
            detail="no_mirror",
        )
    # The list's per-check deadline covers its first mirror's repomd.xml too.
    return dnf_state.check_repository(
        {**target, "url": url, "kind": "repomd"}, now, run_deadline, deadline
    )


def _checked(target, run_deadline):
    try:
        return check_repository(target, dnf_state._now(), run_deadline)
    except Exception as e:
        log(f"yum_state: repository check failed: {type(e).__name__}", "debug")
        return dnf_state._check("error", compared=target["compared"], reason="protocol")


class RepositoryChecks(dnf_state.RepositoryChecks):
    """dnf's schedule and results, yum's checks."""

    def run(self, targets, budget=dnf_state.CHECK_RUN_BUDGET):
        results = {}
        run_deadline = time.monotonic() + budget
        for target in targets[: dnf_state.MAX_CHECKS]:
            if target["url"] is None:
                results[target["key"]] = dnf_state._check(
                    "skipped",
                    compared=target["compared"],
                    reason="not_checkable",
                    detail=target["detail"],
                )
            elif run_deadline - time.monotonic() < dnf_state.CHECK_MIN_TIME:
                results[target["key"]] = dnf_state._check(
                    "skipped", compared=target["compared"], reason="budget"
                )
            else:
                results[target["key"]] = _checked(target, run_deadline)
        self.results = results
        self.run_id = apt_state._new_run_id()
        self.ran_at = time.monotonic()


# --- The read -----------------------------------------------------------------


def collect(
    checks, version=3, run_checks=None, check_budget=dnf_state.CHECK_RUN_BUDGET
):
    """One read: the full payload or {status: error, reason}, each naming
    its manager (E26)."""
    return _collect(dnf_state._Reader(), checks, run_checks, check_budget)


def _collect(reader, checks, run_checks, check_budget):
    named = naming()
    if run_checks is None:
        run_checks = apt_state.checks_enabled()
    osr = dnf_state.read_os_release()
    if osr is None:
        return {"status": "error", "reason": "command_failed", **named}
    try:
        state = _consistent_read(reader)
    except dnf_state.DnfStateError as e:
        return {"status": "error", "reason": e.reason, **named}
    identities = {}
    expansion = state.expansion
    config = dnf_state._Config(
        state.main,
        {i: c.section for i, c in state.configured.items()},
        {},
        state.conf_readable,
    )
    repos = state.repos
    boot = _boot_time()

    if run_checks:
        heads = [
            {
                "key": dnf_state.repository_key(r.id, r.source or ""),
                "client_certificate": _client_certificate(config, r),
            }
            for r in repos
        ]
        targets = check_targets(repos, heads, config, expansion.values)
        if checks.due(targets):
            checks.run(targets, check_budget)

    # Every age after the checks: the server anchors an age at the
    # payload's arrival.
    now = dnf_state._now()
    rows = [
        _repository_row(r, config, state.owners, expansion.releasever, now, identities)
        for r in repos
    ]
    reboot, reboot_truncated = _reboot(state, boot, now, identities)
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
            "id": dnf_state._scrub(osr.get("ID") or None, NAME_MAX),
            "version_id": dnf_state._scrub(osr.get("VERSION_ID") or None, NAME_MAX),
        },
        "basearch": dnf_state._scrub(expansion.basearch, NAME_MAX),
        "repositories": rows,
        "checks": checks_block,
        "reboot": reboot,
        "tz": apt_state._timezone(),
    }
    subscription = dnf_state._subscription(osr, SUBMAN_PLUGIN_CONF, yum_rule=True)
    if subscription is not dnf_state._ABSENT:
        plugins = _plugins(state)
        if plugins is not True:
            # No plugin loads (False), or yum.conf unread (None).
            subscription["plugin_enabled"] = plugins
        payload["subscription"] = subscription
    payload["truncated"] = {
        # Y40: an unreadable .repo file or an unknown stderr line may hide a
        # repository; past the cap the list is cut too (write its rows,
        # prune nothing).
        "repositories": len(_all_ids(state)) > MAX_REPOSITORIES
        or state.cut
        or state.unknown_stderr,
        "reboot_pkgs": reboot_truncated,
    }
    payload = dnf_state.fit_budget(payload)
    digest = apt_state.payload_hash(payload, identities)
    return {"hash": digest, **payload}
