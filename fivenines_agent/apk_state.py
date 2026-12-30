"""Alpine package state: repositories, their checks, pending updates, the
installed list and the reboot.

Read as the agent's own user, never sudo, never a download: `apk --version`,
then, ONLY when every configured repository has its index on this machine,
`apk version -l '<'`, `apk upgrade --simulate` and `apk policy <names>`. With
an index missing apk 3 fetches it when a user asks (all three commands,
measured on 3.0.12) and apk 2.14 answers an empty list with exit 0: such a
read sends `upgrade: null` and `policy: null`, never "nothing pending". Never
`--no-network`: with it `--simulate` leaves out every package that is not
downloaded yet, on both generations, with exit 0 and no word of it.

Everything else is read from files: the repositories (two grammars, `_v2_line`
and `_v3_file`), /etc/apk/world, /etc/apk/arch, /lib/apk/db/installed, the
first members of each index and the kernel's own release file. The files that
make one answer (_watched and the indexes) are the same before and after the
read, the kernel's within it; one retry, then `busy`.

Never sent: an address, a path, a user or a password, an output line.

The contract is tests/fixtures/apk_state_contract_payload.json.
"""

import gzip
import hashlib
import os
import re
import shutil
import stat
import tarfile
import time
import zlib
from urllib.parse import urljoin, urlsplit, urlunsplit

from fivenines_agent import apt_state, dnf_state
from fivenines_agent.apt_state import AptStateError, CheckFailure, FetchStalled, _path
from fivenines_agent.cli import VERSION
from fivenines_agent.debug import log
from fivenines_agent.subprocess_utils import get_clean_env

MANAGER = "apk"
ALPINE = "alpine"

REPOSITORIES = "/etc/apk/repositories"
REPOSITORY_DIRS = ("/etc/apk/repositories.d", "/lib/apk/repositories.d")
CONFIG_FILES = ("/etc/apk/config", "/lib/apk/config")
WORLD = "/etc/apk/world"
ARCH = "/etc/apk/arch"
INSTALLED = "/lib/apk/db/installed"
CACHE_LINK = "/etc/apk/cache"
CACHE = "/var/cache/apk"
KERNELS = "/usr/share/kernel"
MODULES = "/lib/modules"

MAX_REPOSITORIES = 64
MAX_UPGRADE = 5000
MAX_KEPT_BACK = 1000
MAX_POLICY = 10000
MAX_KEYS = 16
NAME_MAX = 64
FIELD_MAX = 256
CONFIG_MAX_BYTES = 1024 * 1024
# What precedes the package list in an index: a signature and DESCRIPTION.
INDEX_HEAD_MEMBERS = 8
INDEX_HEAD_BYTES = 64 * 1024

_VERSION = re.compile(r"apk-tools ((\d+)\.(\d+)[^\s,]*), ")
_REMOTE = ("http://", "https://", "ftp://")
_ALPINE_PATH = re.compile(
    r"(?:^|/)(v\d+\.\d+|edge|latest-stable)/(main|community|testing)$"
)
# How Alpine describes an index ("v3.22.8-176-gc975fdd547f"). Another text is
# somebody's own, not sent.
_DESCRIPTION = re.compile(r"v\d+\.\d+[A-Za-z0-9._-]*")
_VARIABLE = re.compile(r"\$\{([^{}]*)\}")
_VARIABLE_NAME = re.compile(r"(?!APK_)[A-Za-z][A-Za-z0-9_]*")
# Options of apk 3's own configuration under which its lists would not be
# those of the files read here, or would lie (no-network) or download.
_CONFIG_CHANGES_READ = frozenset(
    "arch cache-dir no-cache no-network repositories-file repository"
    " repository-config root".split()
)
_WORLD = re.compile(r"([^@<>=~!]+)(@[^<>=~]+)?([<>=~].*)?")
_ROW = re.compile(
    r"\(\s*\d+/\d+\) (Upgrading|Installing|Purging|Replacing|Reinstalling"
    r"|Downgrading|Updating pinning) (\S+?)(?:@(\S+))?"
    r" \((\S+)(?: -> (\S+))?\)"
)
# apk's two warnings that itself, or what it upgrades first, has an update: the
# list is whole all the same (measured).
_SIMULATION_NOTE = re.compile(
    r"WARNING: This simulation (?:is not reliable as apk-tools upgrade"
    r"|might not reliable as a preupgrade) is available\."
)
_NEWER = re.compile(r"(\S+)\s+< (\S+)(?: @(\S+))?\s*")
_POLICY_NAME = re.compile(r"(\S+) policy:")
_POLICY_VERSION = re.compile(r"  (\S+):")
_POLICY_SOURCE = re.compile(r" {4}(?:@(\S+) )?(\S.*)")
_RELEASE = re.compile(r"[A-Za-z0-9._+~-]{1,128}")


def apk_requested(config):
    """True when the server reads apk payloads (top-level `apk` key)."""
    return isinstance(config, dict) and bool(config.get("apk"))


def events_requested(config):
    """True when the server reads apk's `package_events` (top-level
    `apk_events` key): the installed list is kept and compared only then."""
    return isinstance(config, dict) and bool(config.get("apk_events"))


# What package_state asks every reader of READERS.
requested = apk_requested


def naming(version=None):
    return {"manager": MANAGER}


def choice(osr):
    """package_state's choice under the `apk` key: None off Alpine (ID alone);
    ("apk", None) to read; an `unavailable` naming apk without it; an error
    naming it when os-release cannot be read on a system that has apk (an
    unavailable would clear what the server stored)."""
    found = shutil.which("apk", path=get_clean_env().get("PATH")) is not None
    if osr is None:
        return ("error", naming()) if found else None
    if osr.get("ID") != ALPINE:
        return None
    return (MANAGER, None) if found else ("unavailable", naming())


def _config(path):
    """A file of apk's configuration whole, None when it is not there or cannot
    be read. Over the limit the read ends: apk goes by lines not read here."""
    data = apt_state._read_file(_path(path), CONFIG_MAX_BYTES + 1)
    if data is not None and len(data) > CONFIG_MAX_BYTES:
        raise AptStateError("parse_failed")
    return data


# --- Repositories -------------------------------------------------------------


class _Repository:
    """One line of apk's repositories: what is sent of it, and where its index
    is on this machine."""

    def __init__(self, tag, url, index_url=None):
        self.tag = tag
        # apk names the cached file from the address without its last slash.
        self.url = url.rstrip("/")
        self._index_url = index_url
        if url.startswith("file://"):
            self.local, rest = True, self.url.removeprefix("file://")
        else:
            self.local, rest = url.startswith("/"), self.url
        self.host = self.scheme = "file"
        self.skip = self.local
        if not self.local:
            rest = self._remote()
        self.key = _key(tag, rest)
        found = _ALPINE_PATH.search(rest)
        self.branch, self.name = found.groups() if found else (None, None)

    def _remote(self):
        """Read the address; its host and path, without user nor query."""
        scheme, _sep, tail = self.url.partition("://")
        self.scheme = apt_state.scheme_label(scheme)
        try:
            split = urlsplit(self.url)
            self.host = apt_state.host_label(split) or self.scheme
        except ValueError:
            split, self.host = None, self.scheme
        self.skip = (
            scheme != "https"
            or split is None
            or not split.hostname
            or split.username is not None
            or split.password is not None
            or bool(split.query or split.fragment)
            or "?" in self.url
        )
        return _bare(tail)

    def index_url(self, arch):
        return self._index_url or f"{self.url}/{arch}/APKINDEX.tar.gz"

    def index_path(self, arch, cache_dir):
        """The index apk reads for this line, None when the architecture is
        not known."""
        if arch is None:
            return None
        url = self.index_url(arch)
        if self.local:
            return url.removeprefix("file://")
        name = hashlib.sha1(url.encode("utf-8", "replace"), usedforsecurity=False)
        return f"{cache_dir}/APKINDEX.{name.hexdigest()[:8]}.tar.gz"


def _bare(tail):
    """An address without scheme, user, query, fragment nor last slash."""
    tail = re.split(r"[?#]", tail, maxsplit=1)[0].rstrip("/")
    host, sep, path = tail.partition("/")
    return host.rpartition("@")[2].lower() + sep + path


def _key(tag, bare):
    text = "\0".join((MANAGER, tag or "", bare))
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()


def _label_key(tag, url):
    """The key of a line as `apk policy` prints it: the password in clear on
    2.14 and masked on 3, the last slash kept on 2.14."""
    for prefix in _REMOTE:
        if url.startswith(prefix):
            return _key(tag, _bare(url.removeprefix(prefix)))
    return _key(tag, url.removeprefix("file://").rstrip("/"))


def _significant(line):
    return bool(line) and not line.startswith("#")


def _v2_line(line):
    """A line as apk 2.14 reads it: an optional tag, then all the rest is the
    address. None: apk opens it as a file that is not there."""
    tag = None
    if line.startswith("@"):
        tag, _sep, line = line[1:].replace("\t", " ").partition(" ")
        line = line.lstrip(" ")
    if not line.startswith(_REMOTE + ("/", "file://")):
        return None
    return _Repository(tag, line)


def _expand(text, variables):
    """apk 3's ${name}, None when one is not defined."""
    if any(name not in variables for name in _VARIABLE.findall(text)):
        return None
    return _VARIABLE.sub(lambda m: variables[m.group(1)], text)


def _v3_set(words, variables):
    """`set [-default] key=value`: False when apk refuses it."""
    default = words[:1] == ["-default"]
    name, sep, value = " ".join(words[1:] if default else words).partition("=")
    value = _expand(value, variables)
    if not sep or value is None or not _VARIABLE_NAME.fullmatch(name):
        return False
    if not (default and name in variables):
        variables[name] = value
    return True


def _v3_line(line, variables):
    """The repositories of a line as apk 3 reads it, None when it refuses it."""
    words = [w for w in re.split(r"[ \t]+", line) if w]
    if line[0] in " \t":
        return None
    kind = None
    if words[0] == "set":
        return [] if _v3_set(words[1:], variables) else None
    if words[0] in ("v2", "v3", "ndx"):
        kind = words.pop(0)
    tag = None
    if words and words[0].startswith("@"):
        tag = words.pop(0)[1:]
    expanded = [_expand(w, variables) for w in words]
    if not expanded or None in expanded:
        return None
    url, components = expanded[0], [c for c in expanded[1:] if c]
    if "://" not in url and not url.startswith("/"):
        return None
    if kind is None:
        kind = "ndx" if url.endswith((".adb", ".tar.gz")) else "v2"
    base = url.rstrip("/")
    urls = [f"{base}/{c}" for c in components] or [base]
    arch = variables["APK_ARCH"]
    index = {"v2": None, "v3": f"/{arch}/Packages.adb", "ndx": ""}[kind]
    return [_Repository(tag, u, None if index is None else u + index) for u in urls]


def _v3_file(lines, variables):
    """(the repositories, the lines not read) of one file: apk 3 stops at the
    first line it refuses, often without a word, and reads none after it."""
    found = []
    for i, line in enumerate(lines):
        read = _v3_line(line, variables)
        if read is None:
            return found, len(lines) - i
        found += read
    return found, 0


def _repository_files(major):
    """(the files apk reads, in its order; how many folders cannot be listed)."""
    files, unlisted, seen = [REPOSITORIES], 0, set()
    for directory in REPOSITORY_DIRS[: 1 if major == 2 else 2]:
        try:
            names = sorted(os.listdir(_path(directory)))
        except OSError:
            unlisted += not dnf_state._absent(_path(directory))
            continue
        for name in names:
            hidden = major != 2 and (name.startswith(".") or name in seen)
            if name.endswith(".list") and not hidden:
                files.append(f"{directory}/{name}")
            seen.add(name)
    return files, unlisted


def read_repositories(major, arch):
    """(the lines apk reads, how many it does not, how many files and folders
    cannot be opened)."""
    files, unopened = _repository_files(major)
    unread = 0
    variables = {"APK_ARCH": arch or ""}
    found = []
    for name in files:
        data = _config(name)
        if data is None:
            unopened += not dnf_state._absent(_path(name))
            continue
        # "\n" alone ends a line for apk: a "\r" stays in the address.
        lines = data.decode("utf-8", "replace").split("\n")
        lines = [line for line in lines if _significant(line)]
        if major == 2:
            read = [_v2_line(line) for line in lines]
            unread += read.count(None)
            found += [r for r in read if r is not None]
        else:
            read, skipped = _v3_file(lines, variables)
            unread += skipped
            found += read
    return found, unread, unopened


def _configuration_changes_read(major):
    """Whether apk 3's own configuration (the first file there) holds an
    option that makes its lists other than those of the files read here."""
    if major == 2:
        return False
    for name in CONFIG_FILES:
        data = _config(name)
        if data is None:
            if dnf_state._absent(_path(name)):
                continue
            return True
        words = [
            re.split(r"[\s=]", line.strip().removeprefix("--"), maxsplit=1)[0]
            for line in data.decode("utf-8", "replace").splitlines()
        ]
        return not _CONFIG_CHANGES_READ.isdisjoint(words)
    return False


def _cache_dir():
    """/etc/apk/cache when it leads to a folder, else /var/cache/apk."""
    return CACHE_LINK if os.path.isdir(_path(CACHE_LINK)) else CACHE


def _index_head(path):
    """(when the index was built, its description) from the first members of
    the archive, (None, None) when it is not one we read (apk 3's own format)."""
    try:
        # The signature is a gzip member of its own: tarfile's own "r|gz" stops
        # at its end.
        with gzip.open(_path(path)) as plain, tarfile.open(
            fileobj=plain, mode="r|"
        ) as archive:
            for _count in range(INDEX_HEAD_MEMBERS):
                member = archive.next()
                if member is None or member.size > INDEX_HEAD_BYTES:
                    break
                if member.name == "DESCRIPTION":
                    handle = archive.extractfile(member)
                    text = handle.read() if handle is not None else b""
                    return member.mtime, text.decode("utf-8", "replace").strip()
    except (OSError, EOFError, ValueError, tarfile.TarError, zlib.error):
        pass
    return None, None


# --- One moment ---------------------------------------------------------------


def _regular(path):
    """A regular file's stat, None for anything else."""
    st = apt_state._stat(_path(path)) if path is not None else None
    return st if st is not None and stat.S_ISREG(st.st_mode) else None


def _watched(major):
    """The files, beside the indexes, that move when apk works or an
    administrator edits its configuration."""
    files, _unlisted = _repository_files(major)
    own = (INSTALLED, WORLD, ARCH, CACHE_LINK)
    return [*own, *CONFIG_FILES, *REPOSITORY_DIRS, *files]


def _snapshot(paths):
    """What a change to one of these files moves."""
    marks = []
    for path in paths:
        st = apt_state._stat(_path(path)) if path is not None else None
        marks.append(None if st is None else (st.st_mtime_ns, st.st_size, st.st_ino))
    return marks


def _look(state, paths):
    state.looked.append((paths, _snapshot(paths)))


def _moved(state):
    """Whether one of the files moved since the read looked at it."""
    return any(_snapshot(paths) != marks for paths, marks in state.looked)


class _State:
    """One read, before what it says is made a message."""

    def __init__(self):
        self.looked = []
        self.version = None
        self.arch = None
        self.repositories = []
        self.indexes = []
        self.unreadable = 0
        self.packages = {}
        self.read_at = 0
        self.changed_at = 0
        self.upgrade = None
        self.policy = None
        # The reboot block, and when the kernel it names was installed.
        self.reboot = (None, None)


# --- Packages -----------------------------------------------------------------


def read_installed():
    """{name: (version, architecture)} of apk's own list. Damaged or empty (apk
    is a package itself), it is not read: a list cut short would say that the
    rest was removed."""
    packages, stanza, raw = {}, {}, b""

    def close():
        if stanza:
            if not stanza.get("P") or not stanza.get("V"):
                raise AptStateError("apk_failed")
            packages[stanza["P"]] = (stanza["V"], stanza.get("A"))
            stanza.clear()

    try:
        with open(_path(INSTALLED), "rb") as lines:
            for raw in lines:
                if raw[:2] in (b"P:", b"V:", b"A:"):
                    letter = chr(raw[0])
                    if letter in stanza:
                        raise AptStateError("apk_failed")
                    stanza[letter] = raw[2:].decode("utf-8", "replace").strip()
                elif raw == b"\n":
                    close()
    except OSError:
        raise AptStateError("apk_failed")
    # apk ends each record, the last one too, with an empty line.
    if raw != b"\n" or not packages:
        raise AptStateError("apk_failed")
    return packages


def read_world():
    """{name: (tag, constraint)} of what an administrator asked for, None when
    it cannot be read. A conflict (`!name`) holds no version."""
    data = _config(WORLD)
    if data is None:
        return None
    world = {}
    for word in data.decode("utf-8", "replace").split():
        match = _WORLD.fullmatch(word)
        if match:
            name, tag, constraint = match.groups()
            world[name] = (tag[1:] if tag else None, constraint)
    return world


def parse_simulation(stdout, stderr):
    """([(name, from, to, tag)] of what an upgrade would bring, the names it
    would remove), None on a line that is not known: a list half understood is
    no list."""
    rows, leaving, done = [], set(), False
    for line in stdout.splitlines():
        match = _ROW.fullmatch(line)
        if match:
            word, name, tag, first, second = match.groups()
            if word == "Upgrading" and second:
                rows.append((name, first, second, tag))
            elif word == "Installing" and not second:
                rows.append((name, None, first, tag))
            elif word == "Purging":
                leaving.add(name)
        elif line.startswith("OK: "):
            done = True
        elif not _known_note(line):
            return None
    if not done or not all(_known_note(line) for line in stderr.splitlines()):
        return None
    return rows, leaving


def _known_note(line):
    return not line.strip() or _SIMULATION_NOTE.fullmatch(line) is not None


def parse_newer(text, packages):
    """{name: (version, tag)} of `apk version -l '<'`, None on a line not known. A
    name and its version are one word there: the installed list cuts it."""
    words = {f"{name}-{version}": name for name, (version, _a) in packages.items()}
    newer = {}
    for line in text.splitlines():
        if not line.strip() or line.startswith("Installed:"):
            continue
        match = _NEWER.fullmatch(line)
        if match is None or match.group(1) not in words:
            return None
        newer[words[match.group(1)]] = match.group(2, 3)
    return newer


def parse_policy(text):
    """{name: {version: [(tag, key)]}} of `apk policy`, a repository known by
    the key of its line; None on a line not known."""
    table = {}
    versions, sources = None, None
    for line in text.splitlines():
        if match := _POLICY_NAME.fullmatch(line):
            versions = table.setdefault(match.group(1), {})
            sources = None
        elif (match := _POLICY_VERSION.fullmatch(line)) and versions is not None:
            sources = versions.setdefault(match.group(1), [])
        elif (match := _POLICY_SOURCE.fullmatch(line)) and sources is not None:
            tag, url = match.groups()
            sources.append((tag, _label_key(tag, url)))
        else:
            return None
    return table


def _failed(section, why):
    """One line per failure; the message itself says null."""
    log(f"apk_state: {section} not read: {why}", "info")


def _ask(reader, state, *argv):
    """One of the three commands, the files looked at again just before: apk 3
    fetches an index that went since, or that of a line just added."""
    if _moved(state):
        raise AptStateError("busy")
    return reader.run(["apk", *argv])


def _read_policy(reader, state, names):
    if any(name.startswith("-") for name in names):
        _failed("policy", "a name apk would read as an option")
        return None
    if not names:
        return {}
    code, out, err = _ask(reader, state, "policy", *names)
    # A warning is a repository apk could not read: its packages would be said
    # to have none.
    table = parse_policy(out) if code == 0 and not err.strip() else None
    if table is None or not set(names) <= set(table):
        _failed("policy", f"apk policy ended in {code}")
        return None
    return table


def _pending_row(name, before, after, tag, arch, table, world, sent):
    """tag: the one apk takes it by, that of what asks for it when world does
    not name it."""
    keys = None
    if table is not None:
        taken = (None, tag, world.get(name, (None, None))[0])
        offers = table.get(name, {}).get(after, [])
        keys = {k for offered, k in offers if k in sent and offered in taken}
        keys = sorted(keys)[:MAX_KEYS]
    return {
        "name": apt_state._scrub(name),
        "arch": apt_state._scrub(arch, NAME_MAX),
        "from": apt_state._scrub(before),
        "to": apt_state._scrub(after),
        "keys": keys,
    }


def _upgrade_section(state, install, newer, table, world, sent):
    def row(name, before, after, tag=None):
        arch = state.packages.get(name, (None, state.arch))[1]
        return _pending_row(name, before, after, tag, arch, table, world, sent)

    coming = {change[0] for change in install}
    rows = [row(*change) for change in sorted(install)]
    held = []
    for name in sorted(set(newer) - coming):
        pin = world.get(name, (None, None))[1]
        change = row(name, state.packages[name][0], *newer[name])
        held.append({**change, "pin": apt_state._scrub(pin)})
    install_rows, install_cut = apt_state._capped(rows, MAX_UPGRADE)
    held_rows, held_cut = apt_state._capped(held, MAX_KEPT_BACK)
    return {
        "install": install_rows,
        "kept_back": held_rows,
        "truncated": {"install": install_cut, "kept_back": held_cut},
    }


def _policy_section(state, install, table):
    """The installed list. candidate: what an upgrade brings, the installed
    version when it brings none, null when the upgrade could not be read."""
    listed = {r.key for r in state.repositories}
    coming = None
    if install is not None:
        coming = {name: after for name, _before, after, _tag in install}
    rows = []
    for name, (version, arch) in sorted(state.packages.items()):
        offered = any(
            k in listed for offers in table[name].values() for _t, k in offers
        )
        candidate = None if coming is None else coming.get(name, version)
        rows.append(
            {
                "name": apt_state._scrub(name),
                "arch": apt_state._scrub(arch, NAME_MAX),
                "installed": apt_state._scrub(version),
                "candidate": apt_state._scrub(candidate),
                "no_repository": not offered,
            }
        )
    rows, cut = apt_state._capped(rows, MAX_POLICY)
    return {"rows": rows, "truncated": cut}


def _read_pending(reader, state):
    """state.upgrade and state.policy, each None when its list is not whole."""
    world = read_world()
    install = newer = None
    if state.repositories:
        code, out, err = _ask(reader, state, "version", "-l", "<")
        if code != 0:
            raise AptStateError("apk_failed")
        newer = parse_newer(out, state.packages) if not err.strip() else None
        code, out, err = _ask(reader, state, "upgrade", "--simulate")
        simulated = parse_simulation(out, err) if code == 0 else None
        if simulated is None or newer is None or world is None:
            _failed("upgrade", f"apk upgrade --simulate ended in {code}")
        else:
            install, leaving = simulated
            # What the upgrade removes is not held back.
            newer = {n: found for n, found in newer.items() if n not in leaving}
    names = set(state.packages) | {change[0] for change in install or ()}
    table = _read_policy(reader, state, sorted(names))
    if install is not None:
        sent = {r.key for r in _sent(state.repositories)}
        state.upgrade = _upgrade_section(state, install, newer, table, world, sent)
    if table is not None:
        # No repository: nothing can come, the installed version stays.
        coming = install if state.repositories else []
        state.policy = _policy_section(state, coming, table)


# --- The read -----------------------------------------------------------------


def read_version(reader):
    """(the text apk gives itself, its major) or None for a generation this
    reader does not know."""
    code, out, _err = reader.run(["apk", "--version"])
    match = _VERSION.match(out)
    if code != 0 or match is None:
        raise AptStateError("parse_failed")
    text, major, minor = match.group(1), int(match.group(2)), int(match.group(3))
    return (text, major) if major == 3 or (major, minor) == (2, 14) else None


def _read_arch():
    data = _config(ARCH)
    words = data.decode("utf-8", "replace").split() if data else []
    return words[0] if words else None


def _read_once(reader, version):
    """(the state, whether its files moved during the read)."""
    text, major = version
    state = _State()
    state.version = text
    # Before the first of them is read.
    state.read_at = int(apt_state._now())
    _look(state, _watched(major))
    state.arch = _read_arch()
    found, unread, unopened = read_repositories(major, state.arch)
    state.repositories = found
    configured = _configuration_changes_read(major)
    state.unreadable = unread + unopened + configured
    cache_dir = _cache_dir()
    paths = [r.index_path(state.arch, cache_dir) for r in state.repositories]
    _look(state, paths)
    for path in paths:
        st = _regular(path)
        built, description = _index_head(path) if st is not None else (None, None)
        state.indexes.append((st, built, description))
    state.packages = read_installed()
    installed = _regular(INSTALLED)
    state.changed_at = int(installed.st_mtime) if installed is not None else 0
    # A file that cannot be opened may name the repository of any package.
    known = not configured and not unopened
    if known and all(st is not None for st, _b, _d in state.indexes):
        _read_pending(reader, state)
    state.reboot = _read_reboot(state.packages)
    return state, _moved(state)


def _consistent_read(reader, version):
    for _attempt in range(2):
        try:
            state, moved = _read_once(reader, version)
        except AptStateError as e:
            # A list read while apk writes may fail: tried again too, a
            # timeout has no time left for it.
            if e.reason not in ("apk_failed", "busy") or _attempt:
                raise
            continue
        if not moved:
            return state
    raise AptStateError("busy")


def _sent(repositories):
    """The repositories sent: the first line of a key, MAX_REPOSITORIES."""
    firsts = {}
    for repository in repositories:
        firsts.setdefault(repository.key, repository)
    return list(firsts.values())[:MAX_REPOSITORIES]


# --- Reboot -------------------------------------------------------------------


def _read_reboot(packages):
    """({kernel}, when that kernel was installed); None for the first when a
    file could not be read. The running kernel is compared with the release its
    own flavor's package installed; without a kernel package, or in a
    container, there is no reboot to speak of."""
    try:
        flavors = os.listdir(_path(KERNELS))
    except OSError:
        absent = dnf_state._absent(_path(KERNELS))
        return ({"kernel": None} if absent else None), None
    flavors = [f for f in flavors if f"linux-{f}" in packages]
    if not flavors or apt_state._container() is not None:
        return {"kernel": None}, None
    running = apt_state._running_release()
    flavor = running.rpartition("-")[2]
    kernel = {
        "running": apt_state._scrub(running),
        "flavor": apt_state._scrub(flavor, NAME_MAX),
        "installed": None,
        "package": None,
        "version": None,
        "installed_age_s": None,
    }
    if flavor not in flavors:
        return {"kernel": kernel}, None
    path = _path(f"{KERNELS}/{flavor}/kernel.release")
    release = (apt_state._read_file(path, FIELD_MAX) or b"").strip()
    release = release.decode("utf-8", "replace")
    if not _RELEASE.fullmatch(release):
        return None, None
    package = f"linux-{flavor}"
    version = apt_state._scrub(packages[package][0])
    kernel.update(installed=release, package=package, version=version)
    st = apt_state._stat(_path(f"{MODULES}/{release}"))
    return {"kernel": kernel}, None if st is None else st.st_mtime


def _reboot(state, now, identities):
    """The read's own reboot block, its age as of now."""
    block, installed_at = state.reboot
    if installed_at is not None:
        identities["kernel"] = int(installed_at)
        block["kernel"]["installed_age_s"] = apt_state._age(installed_at, now)
    return block


# --- The repository checks ----------------------------------------------------


def _check(outcome, compared, status=None, remote=None, reason=None):
    return {
        "outcome": outcome,
        "status": status,
        "remote_date": remote,
        "compared_date": compared,
        "reason": reason,
    }


def check_repository(url, compared, now, run_deadline, key=None):
    """One HEAD of the index within CHECK_TIMEOUT and what is left of the run,
    a redirect followed only on the same host over HTTPS."""
    deadline = min(time.monotonic() + apt_state.CHECK_TIMEOUT, run_deadline)
    # The run's remainder, not the repository, ended it.
    late = ("skipped", "budget") if deadline == run_deadline else ("error", "timeout")
    headers = {"User-Agent": f"fivenines-agent/{VERSION} (apk repository check)"}
    origin = apt_state._origin(urlsplit(url))
    verify = apt_state._ca_bundle({})
    for _hop in range(apt_state.MAX_REDIRECTS + 1):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return _check(late[0], compared, reason=late[1])
        try:
            status, answer, _body, _whole = apt_state._bounded_fetch(
                url, headers, None, remaining, verify, key, method="HEAD"
            )
        except FetchStalled:
            return _check("skipped", compared, reason="stalled")
        except CheckFailure as failure:
            if failure.reason == "timeout":
                return _check(late[0], compared, reason=late[1])
            return _check("error", compared, reason=failure.reason)
        if status in apt_state._REDIRECTS and answer.get("location"):
            following = urlsplit(urljoin(url, answer["location"]))
            if (
                following.scheme != "https"
                or following.username is not None
                or following.password is not None
                or following.query
                or apt_state._origin(following) != origin
            ):
                break
            url = urlunsplit(following._replace(fragment=""))
            continue
        if status != 200:
            return _check("http_error", compared, status)
        remote = apt_state._iso_date(answer.get("last-modified"))
        if remote is None:
            return _check("rejected", compared, status, reason="no_date")
        if apt_state._epoch(remote) > now + apt_state.FUTURE_DATE_TOLERANCE:
            return _check("rejected", compared, status, reason="future_date")
        return _check("answered", compared, status, remote)
    return _check("error", compared, status, reason="redirect")


def _checked(target, run_deadline):
    try:
        return check_repository(
            target["url"],
            target["compared"],
            apt_state._now(),
            run_deadline,
            target["key"],
        )
    except Exception as e:
        log(f"apk_state: repository check failed: {type(e).__name__}", "debug")
        return _check("error", target["compared"], reason="protocol")


class RepositoryChecks(apt_state.RepositoryChecks):
    """apt_state's schedule (every 6 h, or a repository new since), apk's
    checks."""

    def run(self, targets, budget=apt_state.CHECK_RUN_BUDGET):
        results = {}
        run_deadline = time.monotonic() + budget
        for target in targets:
            if target["url"] is None:
                result = _check("skipped", target["compared"], reason="not_checkable")
            elif run_deadline - time.monotonic() < apt_state.CHECK_MIN_TIME:
                result = _check("skipped", target["compared"], reason="budget")
            else:
                result = _checked(target, run_deadline)
            results[target["key"]] = result
        self.results = results
        self.run_id = apt_state._new_run_id()
        self.ran_at = time.monotonic()


# --- The payload --------------------------------------------------------------


def _index_date(built):
    return dnf_state._iso(built)


def _description(text):
    text = apt_state._scrub(text)
    return text if text and _DESCRIPTION.fullmatch(text) else None


def _check_targets(state):
    """One target per repository sent; an address the agent must not ask, and
    an index in apk 3's own format (no date to compare), has none."""
    targets = []
    rows = dict(zip(state.repositories, state.indexes))
    for repository in _sent(state.repositories):
        url = repository.index_url(state.arch)
        skip = repository.skip or state.arch is None or url.endswith(".adb")
        targets.append(
            {
                "key": repository.key,
                "url": None if skip else url,
                "compared": _index_date(rows[repository][1]),
            }
        )
    return targets


def _repository_rows(state, now, identities):
    rows = []
    indexes = dict(zip(state.repositories, state.indexes))
    for repository in _sent(state.repositories):
        st, built, description = indexes[repository]
        if st is not None:
            identities.setdefault("refreshed", {})[repository.key] = int(st.st_mtime)
        rows.append(
            {
                "key": repository.key,
                "host": repository.host,
                "scheme": repository.scheme,
                "branch": repository.branch,
                "name": repository.name,
                "tag": apt_state._scrub(repository.tag),
                "has_index": st is not None,
                "index_date": _index_date(built),
                "description": _description(description),
                "refreshed_age_s": (
                    None if st is None else apt_state._age(st.st_mtime, now)
                ),
            }
        )
    return rows


def _os(osr):
    if not osr:
        return None
    return {
        "id": apt_state._scrub(osr.get("ID"), NAME_MAX),
        "version_id": apt_state._scrub(osr.get("VERSION_ID"), NAME_MAX),
    }


def collect(
    checks,
    version=None,
    run_checks=None,
    check_budget=apt_state.CHECK_RUN_BUDGET,
    events=None,
):
    """One read: the full payload, {status: error, reason}, or {status:
    unavailable} on a generation this reader does not know, each naming apk.
    events: the reader of the change history (apk_events, under the server's
    `apk_events`); without it neither `package_events` nor its flag is sent."""
    named = naming()
    if run_checks is None:
        run_checks = apt_state.checks_enabled()
    osr = dnf_state.read_os_release()
    reader = apt_state._Reader()
    try:
        known = read_version(reader)
        if known is None:
            return {"status": "unavailable", **named}
        state = _consistent_read(reader, known)
    except AptStateError as e:
        return {"status": "error", "reason": e.reason, **named}
    if events is not None:
        # Before the checks: a slow mirror must not lose a change.
        history, history_cut = events.read(
            state.packages, state.read_at, state.changed_at
        )

    if run_checks:
        targets = _check_targets(state)
        if checks.due(targets):
            checks.run(targets, check_budget)
        ran_at = checks.ran_at
        checks_block = {
            "enabled": True,
            "run_id": checks.run_id,
            "age_s": max(0, int(time.monotonic() - ran_at)),
        }
    else:
        checks.clear()
        checks_block = {"enabled": False, "run_id": None, "age_s": None}

    # Every age after the checks: the server anchors an age at the payload's
    # arrival.
    now = apt_state._now()
    identities = {}
    rows = _repository_rows(state, now, identities)
    for row in rows:
        row["check"] = checks.results.get(row["key"])
    payload = {
        "status": "ok",
        **named,
        "apk_version": apt_state._scrub(state.version, NAME_MAX),
        "os": _os(osr),
        "arch": apt_state._scrub(state.arch, NAME_MAX),
        "repositories": rows,
        "unreadable_sources": state.unreadable,
        "checks": checks_block,
        "reboot": _reboot(state, now, identities),
        "upgrade": state.upgrade,
        "policy": state.policy,
        "truncated": {
            "repositories": len({r.key for r in state.repositories}) > len(rows)
        },
    }
    if events is not None:
        payload["package_events"] = history
        payload["truncated"]["package_events"] = history_cut
    payload = dnf_state.fit_budget(payload)
    for section in ("upgrade", "policy"):
        payload[section] = apt_state._with_hash(payload[section])
    digest = apt_state.payload_hash(payload, identities)
    return {"hash": digest, **payload}
