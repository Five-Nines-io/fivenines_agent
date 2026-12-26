"""Unit tests for fivenines_agent/yum_state.py (YUM.1).

The end-to-end payloads are pinned by tests/test_yum_state_contract.py, which
replays recorded yum output through the reader; these tests cover each rule
and failure path on its own, each named with the design decision (Y*, E*)
or the controller's ruling (P1-P3, R1-R6) it proves.
"""

import json
import os
import re
import sys
import time
import types

import pytest

from fivenines_agent import apt_state, dnf_state, yum_state
from tests import yum_state_replay

pytestmark = pytest.mark.skipif(
    sys.platform == "win32", reason="yum_state reads Red Hat-family hosts"
)

LISTING = " ".join(yum_state.LISTING_ARGV)
QA = " ".join(["rpm", "-qa", "--qf", dnf_state.RPM_QA_QF])
WHATPROVIDES = " ".join(
    [
        "rpm",
        "-q",
        "--whatprovides",
        dnf_state.RELEASEVER_PROVIDE,
        "--qf",
        dnf_state.RELEASE_QF,
    ]
)
OWNER_QF = "%{NAME}\\n"
KERNEL_QF = "%{NAME}|%{ARCH}|%|EPOCH?{%{EPOCH}:}:{}|%{VERSION}-%{RELEASE}\\n"
NOW = 1_800_000_000
CACHE = "/var/cache/yum/x86_64/7"

# --- helpers ------------------------------------------------------------------


@pytest.fixture(autouse=True)
def every_id_known(request, monkeypatch):
    """These tests find their rows by the id yum has. What is sent of an
    id is test_dnf_state.py's, and the tests' here that ask for `real_labels`."""
    if "real_labels" not in request.fixturenames:
        monkeypatch.setattr(dnf_state, "_known_id", lambda repo_id: True)


@pytest.fixture
def real_labels():
    """The rule as it is."""


@pytest.fixture
def root(tmp_path, monkeypatch):
    monkeypatch.setattr(apt_state, "_ROOT", str(tmp_path))
    return tmp_path


def put(root, path, content=b"", mtime=None):
    target = os.path.join(str(root), path.lstrip("/"))
    os.makedirs(os.path.dirname(target), exist_ok=True)
    with open(target, "wb") as f:
        f.write(content if isinstance(content, bytes) else content.encode())
    if mtime is not None:
        os.utime(target, (mtime, mtime))
    return target


def mkdir(root, path):
    target = os.path.join(str(root), path.lstrip("/"))
    os.makedirs(target, exist_ok=True)
    return target


class FakeReader:
    """A _Reader answering by argv: a (rc, stdout, stderr) tuple, an
    exception (raised), or absent (command_failed)."""

    def __init__(self, answers):
        self.answers = answers
        self.calls = []

    def run(self, argv):
        key = " ".join(argv)
        self.calls.append(key)
        answer = self.answers.get(key, dnf_state.DnfStateError("command_failed"))
        if isinstance(answer, Exception):
            raise answer
        return answer

    optional = dnf_state._Reader.optional


def listing(*blocks, header='Loading "ovl" plugin\nConfig time: 0.005\n'):
    out = header
    for block in blocks:
        for name, value in block:
            out += f"{name:<13}: {value}\n"
        out += "\n"
    return out + "repolist: 0\n"


def block(repo_id, name="R", baseurl=None, expire="21600 second(s) (last: Unknown)"):
    fields = [("Repo-id", repo_id), ("Repo-name", name)]
    if baseurl:
        fields.append(("Repo-baseurl", baseurl))
    fields.append(("Repo-expire", expire))
    return fields


def repomd(timestamp):
    return (
        "<repomd><data type='primary'><timestamp>%d</timestamp></data></repomd>"
        % timestamp
    )


REPO_FILE = (
    "[base]\nname=CentOS-$releasever - Base\n"
    "baseurl=https://vault.centos.org/centos/$releasever/os/$basearch/\n"
    "enabled=1\n"
)


def host(root, monkeypatch, repo_file=REPO_FILE, conf_mtime=NOW - 9000):
    """A CentOS 7 host: os-release, yum.conf, one .repo file, the cache of
    base (gen, packages, repomd.xml and cookie newer than the file)."""
    put(root, "/etc/os-release", 'ID="centos"\nVERSION_ID="7"\n')
    put(
        root,
        "/etc/yum.conf",
        "[main]\ncachedir=/var/cache/yum/$basearch/$releasever\n",
        NOW - 9500,
    )
    put(root, "/etc/yum.repos.d/CentOS-Base.repo", repo_file, conf_mtime)
    for sub in ("gen", "packages"):
        mkdir(root, f"{CACHE}/base/{sub}")
    put(root, f"{CACHE}/base/repomd.xml", repomd(NOW - 86400), NOW - 86400)
    put(root, f"{CACHE}/base/cachecookie", b"", NOW - 600)
    put(root, "/proc/stat", "cpu 1\nbtime %d\n" % (NOW - 3600))
    monkeypatch.setattr(dnf_state, "_now", lambda: NOW)
    monkeypatch.setattr(dnf_state, "_machine", lambda: "x86_64")
    monkeypatch.setattr(dnf_state, "_euid", lambda: 1000)
    monkeypatch.setattr(apt_state, "_running_release", lambda: "3.10.0-1.el7.x86_64")
    monkeypatch.setattr(apt_state, "_container", lambda: None)
    monkeypatch.setattr(apt_state, "_timezone", lambda: "UTC")
    monkeypatch.setattr(apt_state, "_new_run_id", lambda: "0" * 32)
    # The download's ctime: repomd.xml's mtime is the source's Last-Modified.
    ctimes = {f"{CACHE}/base/repomd.xml": NOW - 1200}
    monkeypatch.setattr(
        yum_state,
        "_ctime",
        lambda path, st: ctimes.get(
            "/" + os.path.relpath(path, str(root)), st.st_mtime
        ),
    )
    return ctimes


def answers(listed=None, rc=0, stderr="", disabled=(), **extra):
    """The commands of a read of host()'s system."""
    argv = " ".join(yum_state.listing_argv(disabled))
    out = {
        argv: (
            rc,
            (
                listed
                if listed is not None
                else listing(
                    block(
                        "base/7/x86_64",
                        "CentOS-7 - Base",
                        "https://vault.centos.org/centos/7/os/x86_64/",
                    )
                )
            ),
            stderr,
        ),
        QA: (
            0,
            "kernel|x86_64|3.10.0-1.el7|%d\nglibc|x86_64|2.17-1.el7|%d\n"
            % (NOW - 7200, NOW - 7200),
            "",
        ),
        WHATPROVIDES: (0, "centos-release|7\n", ""),
        "rpm -q --provides centos-release": (0, "system-release(releasever) = 7\n", ""),
        f"rpm -qf --qf {OWNER_QF} /etc/yum.repos.d/CentOS-Base.repo": (
            0,
            "centos-release\n",
            "",
        ),
        f"rpm -qf --qf {KERNEL_QF} /boot/vmlinuz-3.10.0-1.el7.x86_64": (
            0,
            "kernel|x86_64|3.10.0-1.el7\n",
            "",
        ),
    }
    out.update(extra)
    return out


def listing_call(reader):
    return next(c for c in reader.calls if c.startswith("yum "))


def read(reader, checks=None, run_checks=False):
    return yum_state._collect(
        reader, checks or yum_state.RepositoryChecks(), run_checks, 30
    )


def rows(payload):
    return {r["id"]: r for r in payload["repositories"]}


# --- The gate and the dispatch (Y2, Y3, Y15, Y20, Y34) --------------------------


def test_requested_is_the_top_level_yum_key():
    """Y2: its own key, never `dnf`."""
    assert yum_state.yum_requested({"yum": True})
    assert yum_state.requested is yum_state.yum_requested
    assert not yum_state.yum_requested({"dnf": True})
    assert not yum_state.yum_requested({"yum": False})
    assert not yum_state.yum_requested(None)


@pytest.mark.parametrize(
    "osr, reads",
    [
        ({"ID": "amzn", "VERSION_ID": "2"}, True),
        ({"ID": "amzn", "VERSION_ID": "2023"}, False),
        ({"ID": "rhel", "VERSION_ID": "7.9"}, True),
        ({"ID": "centos", "VERSION_ID": "7"}, True),
        ({"ID": "ol", "ID_LIKE": "fedora", "VERSION_ID": "7.9"}, True),
        ({"ID": "scientific", "VERSION_ID": "7.9"}, True),
        ({"ID": "CentOS", "VERSION_ID": "7"}, True),
        # EL 6 and older, an EL 8: not the reader's.
        ({"ID": "centos", "VERSION_ID": "6.10"}, False),
        ({"ID": "rhel", "VERSION_ID": "8.10"}, False),
        # Y34: by ID alone; a derivative known only by ID_LIKE keeps DNF.3's
        # daily unavailable.
        ({"ID": "virtuozzo", "ID_LIKE": "rhel centos", "VERSION_ID": "7"}, False),
        ({"ID": "fedora", "VERSION_ID": "7"}, False),
        ({"VERSION_ID": "7"}, False),
        (None, False),
    ],
)
def test_runs_on_the_server_s_set(osr, reads):
    assert yum_state.runs_on(osr) is reads


def test_choice(root, monkeypatch):
    """Y3, Y15, Y20: never as root, a reason on every unavailable."""
    assert yum_state.choice({"ID": "rhel", "VERSION_ID": "8"}) is None
    el7 = {"ID": "rhel", "VERSION_ID": "7.9"}
    monkeypatch.setattr(dnf_state, "_euid", lambda: 0)
    assert yum_state.choice(el7) == (
        "unavailable",
        {"manager": "yum", "reason": "root"},
    )
    monkeypatch.setattr(dnf_state, "_euid", lambda: 1000)
    monkeypatch.setattr(yum_state, "_which", lambda name: None)
    assert yum_state.choice(el7) == (
        "unavailable",
        {"manager": "yum", "reason": "not_found"},
    )
    monkeypatch.setattr(yum_state, "_which", lambda name: "/usr/bin/yum")
    assert yum_state.choice(el7) == ("yum", 3)


def test_which_uses_the_clean_path(monkeypatch):
    seen = {}

    def which(name, path=None):
        seen[name] = path
        return None

    monkeypatch.setattr(yum_state.shutil, "which", which)
    assert yum_state._which("yum") is None
    assert seen["yum"] == yum_state.get_clean_env().get("PATH")


def test_naming_has_no_version():
    """E26: every message names yum, with no version field."""
    assert yum_state.naming() == {"manager": "yum"}
    assert yum_state.naming(3) == {"manager": "yum"}


# --- yum's variables and configuration (Y6, Y21) --------------------------------


def test_read_variable(root):
    path = put(root, "/etc/yum/vars/awsregion", "us-east-1\nignored\n")
    assert yum_state._read_variable(path) == "us-east-1"
    path = put(root, "/etc/yum/vars/empty", "")
    assert yum_state._read_variable(path) == ""
    os.symlink(path, os.path.join(str(root), "etc/yum/vars/link"))
    assert (
        yum_state._read_variable(os.path.join(str(root), "etc/yum/vars/link")) is None
    )
    # yum skips a directory too (open raises EISDIR).
    mkdir(root, "/etc/yum/vars/sub")
    assert yum_state._read_variable(os.path.join(str(root), "etc/yum/vars/sub")) is None
    # Gone between the listing and the lstat: unknown, never skipped.
    nope = os.path.join(str(root), "nope")
    assert yum_state._read_variable(nope) is yum_state._UNREADABLE
    long = "x" * (yum_state.VARIABLE_MAX_BYTES + 1)
    assert (
        yum_state._read_variable(put(root, "/etc/yum/vars/long", long))
        is yum_state._UNREADABLE
    )
    # A first line longer than the limit is unknown; one at the limit is read.
    assert (
        yum_state._read_variable(put(root, "/etc/yum/vars/line", long + "\n"))
        is yum_state._UNREADABLE
    )
    at = long[:-1]
    assert yum_state._read_variable(put(root, "/etc/yum/vars/at", at + "\nmore")) == at


def test_read_variable_unreadable(root, monkeypatch):
    path = put(root, "/etc/yum/vars/x", "v\n")
    monkeypatch.setattr(apt_state, "_read_file", lambda path, limit: None)
    assert yum_state._read_variable(path) is yum_state._UNREADABLE


def test_variables(root, monkeypatch):
    assert yum_state._variables() == ({}, set())
    put(root, "/etc/yum/vars/b", "2\n")
    put(root, "/etc/yum/vars/a", "1")
    assert yum_state._variables() == ({"a": "1", "b": "2"}, set())
    os.symlink("/nowhere", os.path.join(str(root), "etc/yum/vars/c"))
    assert yum_state._variables() == ({"a": "1", "b": "2"}, set())
    put(root, "/etc/yum/vars/Region", "x\n")
    read_file = apt_state._read_file
    monkeypatch.setattr(
        apt_state,
        "_read_file",
        lambda path, limit: None if path.endswith("Region") else read_file(path, limit),
    )
    # The name as written: yum looks a variable up by its lowercased name.
    assert yum_state._variables() == ({"a": "1", "b": "2"}, {"Region"})


def test_variables_unlistable_is_unknown(root, monkeypatch):
    mkdir(root, "/etc/yum/vars")

    def refuse(path):
        raise PermissionError(13, "denied")

    monkeypatch.setattr(yum_state.os, "listdir", refuse)
    assert yum_state._variables() is None


def test_expand_is_yum_s_var_replace():
    variables = {"releasever": "7", "basearch": "x86_64"}
    assert yum_state.expand("$releasever/$BaseArch/$unknown", variables) == (
        "7/x86_64/$unknown"
    )
    assert yum_state.expand(None, variables) is None
    assert yum_state.named_variables("$a/$B/x") == {"a", "b"}
    assert yum_state.named_variables(None) == set()


@pytest.mark.parametrize(
    "raw, seconds",
    [
        (None, 21600),
        ("300", 300),
        ("-1", -1),
        ("never", -1),
        ("", None),
        ("1d", 86400),
        ("2h", 7200),
        ("1.5H", 5400),
        ("3m", 180),
        ("4s", 4),
        ("2w", None),
        ("abc", None),
        ("x5", None),
        ("1e3", 1000),
        ("infs", None),
        ("nanm", None),
        ("-5", None),
    ],
)
def test_parse_seconds(raw, seconds):
    assert yum_state.parse_seconds(raw, 21600) == seconds


def test_urls():
    assert yum_state._urls("a, b\n c") == ["a", "b", "c"]
    assert yum_state._urls(None) == []


def test_reposdirs():
    assert yum_state._reposdirs({}) == list(yum_state.YUM_REPOSDIRS)
    assert yum_state._reposdirs({"reposdir": "/a, /b"}) == ["/a", "/b"]


def test_repo_files(root):
    put(root, "/etc/yum.repos.d/b.repo", "[b]\nbaseurl=https://b/\n", 100)
    put(root, "/etc/yum.repos.d/a.repo", "[a]\nbaseurl=https://a/\n", 200)
    put(root, "/etc/yum.repos.d/notes.txt", "[x]\n")
    files, cut = yum_state._repo_files({})
    assert [f.path for f in files] == [
        "/etc/yum.repos.d/a.repo",
        "/etc/yum.repos.d/b.repo",
    ]
    assert files[0].mtime == 200 and not cut


def test_repo_files_an_unreadable_file_cuts_the_list(root, monkeypatch):
    """Y40: yum, as the agent's user, would miss it too."""
    put(root, "/etc/yum.repos.d/a.repo", "[a]\n")
    monkeypatch.setattr(dnf_state, "_ini", lambda path: None)
    assert yum_state._repo_files({}) == ([], True)


def test_repo_files_a_file_gone_meanwhile_cuts_the_list(root, monkeypatch):
    put(root, "/etc/yum.repos.d/a.repo", "[a]\n")
    monkeypatch.setattr(apt_state, "_stat", lambda path: None)
    assert yum_state._repo_files({}) == ([], True)


def test_repo_files_an_unlistable_directory_cuts_the_list(root, monkeypatch):
    mkdir(root, "/etc/yum.repos.d")

    def refuse(path):
        raise PermissionError(13, "denied")

    monkeypatch.setattr(yum_state.os, "listdir", refuse)
    assert yum_state._repo_files({}) == ([], True)


def test_configured_repositories_first_definition_wins(root):
    """yum keeps an id's first definition, enabled or not, and expands every
    line of a .repo file (ConfigPreProcessor), its section names too."""
    put(root, "/etc/yum.repos.d/a.repo", "[dup]\nenabled=0\n[main]\nenabled=1\n")
    put(
        root,
        "/etc/yum.repos.d/b.repo",
        "[dup]\nenabled=1\n[r-$releasever]\nname=R $releasever\nenabled=$on\n[off]\nenabled=0\n",
    )
    files, _cut = yum_state._repo_files({})
    repos = yum_state.configured_repositories(files, {"releasever": "7", "on": "1"}, {})
    assert sorted(repos) == ["r-7"]
    assert repos["r-7"].section["name"] == "R 7"
    assert repos["r-7"].raw["name"] == "R $releasever"
    # [main]'s enabled is the default of a section without one.
    put(root, "/etc/yum.repos.d/c.repo", "[c]\nbaseurl=https://c/\n")
    files, _cut = yum_state._repo_files({})
    assert "c" in yum_state.configured_repositories(files, {}, {})
    assert "c" not in yum_state.configured_repositories(files, {}, {"enabled": "0"})


# --- The listing (Y3, Y39, Y40, P1, P2, P3) -----------------------------------


def test_listing_argv():
    """Y39: the canonical argv where nothing is disabled; P1: one
    --disablerepo each before the command."""
    assert yum_state.listing_argv() == list(yum_state.LISTING_ARGV)
    assert yum_state.listing_argv(["a", "b"]) == [
        "yum",
        "-C",
        "-d",
        "0",
        "--setopt=usercache=0",
        "--setopt=*.skip_if_unavailable=1",
        "--disablerepo=a",
        "--disablerepo=b",
        "repolist",
        "-v",
        "enabled",
    ]


def test_parse_listing_skips_the_header_and_joins_a_wrapped_value():
    """P3: stdout before the first Repo-id is yum's header; a wrapped
    Repo-name is joined; an indented sub-field ends a value."""
    text = (
        'Loading "ovl" plugin\n'
        "Not root, Subscription Management repositories not updated\n"
        "Repo-id      : ubi-7/7Server/x86_64\n"
        "Repo-name    : Red Hat Universal Base\n"
        "             : Image 7 Server\n"
        "Repo-expire  : 21600 second(s) (last: Sat Dec 19 14:32:43 2026)\n"
        "  Filter     : read-only:present\n"
        "             : not a continuation of the expire\n"
        "Repo-name    : a second name is not read\n"
        "             : nor its continuation\n"
        "\n"
        "repolist: 5\n"
    )
    [parsed] = yum_state.parse_listing(text)
    assert parsed["Repo-name"] == "Red Hat Universal Base Image 7 Server"
    assert parsed["Repo-expire"].startswith("21600")


def test_parse_listing_refuses_a_field_before_any_id():
    """P3, R3: a shape never seen is parse_failed."""
    with pytest.raises(yum_state.YumStateError) as e:
        yum_state.parse_listing("Repo-name    : orphan\n")
    assert e.value.reason == "parse_failed"


def test_listed():
    listed = yum_state._Listed(
        {
            "Repo-id": "base/7/x86_64",
            "Repo-name": "B",
            "Repo-baseurl": "https://a/, https://b/ (2 more)",
            "Repo-expire": "300 second(s) (last: Unknown)",
        }
    )
    assert (listed.id, listed.suffix) == ("base", ["7", "x86_64"])
    assert listed.baseurls == ["https://a/", "https://b/"]
    assert listed.expire == 300
    assert listed.metalink is None and listed.mirrorlist is None
    bare = yum_state._Listed({"Repo-id": "plain"})
    assert (bare.id, bare.suffix, bare.baseurls) == ("plain", [], [])


def test_read_listing_exit_1_is_yum_failed():
    reader = FakeReader({LISTING: (1, "", "Error making cache directory")})
    with pytest.raises(yum_state.YumStateError) as e:
        yum_state.read_listing(reader)
    assert e.value.reason == "yum_failed"


def test_read_listing_a_block_without_an_id_is_parse_failed():
    reader = FakeReader({LISTING: (0, "Repo-id      : /7\n\nrepolist: 0\n", "")})
    with pytest.raises(yum_state.YumStateError) as e:
        yum_state.read_listing(reader)
    assert e.value.reason == "parse_failed"


def test_read_listing_keeps_an_id_s_first_block():
    text = listing(block("a/7", "first"), block("a/8", "second"))
    listed, unknown = yum_state.read_listing(FakeReader({LISTING: (0, text, "")}))
    assert listed["a"].name == "first" and not unknown


OVL = "ovl: Error while doing RPMdb copy-up:\n[Errno 13] Permission denied: '/var/lib/rpm/__db.003'\n"


@pytest.mark.parametrize(
    "stderr, unknown",
    [
        ("", False),
        ("\n", False),
        (OVL, False),
        (OVL.replace("__db.003", "Triggername"), False),
        # P2: either line alone is unknown.
        ("ovl: Error while doing RPMdb copy-up:\n", True),
        ("[Errno 13] Permission denied: '/var/lib/rpm/__db.003'\n", True),
        (
            "ovl: Error while doing RPMdb copy-up:\n[Errno 13] Permission denied: '/etc/x'\n",
            True,
        ),
        (
            "ovl: Error while doing RPMdb copy-up:\n[Errno 13] Permission denied: '/var/lib/rpm/a/b'\n",
            True,
        ),
        (OVL + "File contains no section headers.\n", True),
        ("Repository 'x' is missing name in configuration, using id\n", True),
    ],
)
def test_stderr_unknown(stderr, unknown):
    """Y40, P2: only the ovl plugin's two lines are known."""
    assert yum_state.stderr_unknown(stderr) is unknown


# --- The pre-check (P1) -------------------------------------------------------


def test_missing_cache_is_enoent_only(root, monkeypatch):
    """P1: a missing <id>, <id>/gen or <id>/packages disables the repository;
    any other answer leaves yum to decide."""
    assert yum_state._missing_cache(CACHE, "r") is True
    mkdir(root, f"{CACHE}/r")
    assert yum_state._missing_cache(CACHE, "r") is True
    mkdir(root, f"{CACHE}/r/gen")
    assert yum_state._missing_cache(CACHE, "r") is True
    mkdir(root, f"{CACHE}/r/packages")
    assert yum_state._missing_cache(CACHE, "r") is False

    def refuse(path):
        raise PermissionError(13, "denied")

    monkeypatch.setattr(yum_state.os, "lstat", refuse)
    assert yum_state._missing_cache(CACHE, "s") is False


def test_a_repository_without_cache_directories_is_disabled_for_the_listing(
    root, monkeypatch
):
    """Y3 as P1 amended it: the read runs with --disablerepo=<id> and sends
    the repository without metadata; a section whose id holds a character
    outside yum's own is no repository (yum: "Bad id for repo"), so no glob
    ever widens the disable."""
    host(
        root,
        monkeypatch,
        REPO_FILE
        + "[new]\nbaseurl=https://n/\nenabled=1\n"
        + "[we*ird]\nbaseurl=https://w/\nenabled=1\n",
    )
    reader = FakeReader(answers(disabled=["new"]))
    payload = read(reader)
    assert listing_call(reader) == " ".join(yum_state.listing_argv(["new"]))
    assert payload["status"] == "ok"
    repos = rows(payload)
    assert repos["new"]["has_metadata"] is False
    assert repos["new"]["confirmed_age_s"] is None
    assert repos["base"]["has_metadata"] is True
    assert "we*ird" not in repos and "we*ird" not in listing_call(reader)


YUM_CONF_REPO = (
    "[main]\ncachedir=/var/cache/yum/$basearch/$releasever\n"
    "[local]\nname=Local\nbaseurl=https://local.example.com/$releasever/\n"
    "enabled=1\n"
    "[base]\nbaseurl=https://conf.example.com/os/\nenabled=1\n"
    "[installed]\nbaseurl=https://i.example.com/\nenabled=1\n"
)


def test_yum_conf_s_own_repositories_come_first(root, monkeypatch):
    """yum's getReposFromConfig reads yum.conf's repository sections before
    the reposdir: one without a cache is disabled for the listing (else yum
    exits 1, P1), its configuration is yum.conf (its time, its options), it
    names no release package, and yum.conf's definition of an id wins over
    a .repo file's; `[installed]` is no repository."""
    # Added by the /gstack-ship review (YUM.1, p1/red-team#2).
    # Value: protects=a yum.conf-defined repo reaching --disablerepo and the
    # payload with yum's own precedence; fails_when=yum.conf sections are read
    # as [main] only (yum_failed on every read) or after the .repo files;
    # why_new=no test defined a repository in yum.conf; seam=none;
    # no_claim=yum's stderr for a duplicate id (the unknown-stderr rule's)
    host(root, monkeypatch)
    put(root, "/etc/yum.conf", YUM_CONF_REPO, NOW - 100)
    reader = FakeReader(answers(disabled=["local"]))
    seen = []

    class Checks(yum_state.RepositoryChecks):
        def run(self, targets, budget=0):
            seen.extend(targets)

    payload = read(reader, checks=Checks(), run_checks=True)
    assert listing_call(reader) == " ".join(yum_state.listing_argv(["local"]))
    repos = rows(payload)
    assert sorted(repos) == ["base", "local"]
    local = repos["local"]
    assert (local["host"], local["name"]) == ("local.example.com", "Local")
    assert local["release_package"] is None
    assert local["has_metadata"] is False
    target = next(t for t in seen if t["key"] == local["key"])
    assert (target["kind"], target["detail"]) == ("repomd", None)
    assert not any("/etc/yum.conf" in c for c in reader.calls if c.startswith("rpm"))
    # yum.conf's base wins; its configuration (yum.conf, NOW - 100) is newer
    # than base's cookie and repomd download: not its source's cache.
    assert repos["base"]["host"] == "conf.example.com"
    assert repos["base"]["has_metadata"] is False


def test_configured_repositories_skip_what_yum_skips():
    """main, installed and an id outside yum's charset are no repository; an
    expanded id is checked, as yum checks the preprocessed section."""
    files = [
        yum_state._RepoFile(
            "/f",
            {
                "main": {"enabled": "1"},
                "installed": {},
                "b@d": {},
                "r-$basearch": {},
                "": {},
            },
            1,
        )
    ]
    repos = yum_state.configured_repositories(files, {"basearch": "x86_64"}, {})
    assert sorted(repos) == ["r-x86_64"]


def test_an_unreadable_cache_directory_is_left_to_yum(root, monkeypatch):
    """P1: EACCES is not ENOENT: the canonical argv runs."""
    host(root, monkeypatch, REPO_FILE + "[new]\nbaseurl=https://n/\nenabled=1\n")
    real = os.lstat

    def lstat(path):
        if path.endswith("/new"):
            raise PermissionError(13, "denied")
        return real(path)

    monkeypatch.setattr(yum_state.os, "lstat", lstat)
    reader = FakeReader(answers())
    assert read(reader)["status"] == "ok"
    assert listing_call(reader) == LISTING


def test_the_recorded_exit_1_without_the_pre_check(tmp_path, monkeypatch):
    """P1: the probe's recording of the canonical argv on a host with a
    repository configured after root's last yum run: yum exits 1."""
    monkeypatch.setattr(yum_state, "_missing_cache", lambda cache_dir, repo_id: False)
    inputs = yum_state_replay.load_inputs("centos7_nocache_exit1")
    spec = inputs["commands"][LISTING]
    assert spec["rc"] == 1
    assert "Error making cache directory" in spec["stderr"]
    assert "nocacheprobe" in spec["stderr"]
    payload = yum_state_replay.collect("centos7_nocache_exit1", tmp_path)
    assert payload == {"status": "error", "reason": "yum_failed", "manager": "yum"}


def test_the_same_host_with_the_pre_check(tmp_path):
    """The re-recording with the ruled argv reads ok (contract scenario)."""
    payload = yum_state_replay.collect("centos7_vault", tmp_path)
    assert payload["status"] == "ok"
    assert rows(payload)["nocacheprobe"]["has_metadata"] is False


# --- The expansion (Y6, Y21) ----------------------------------------------------


def test_expansion_prefers_the_vars_files(root, monkeypatch):
    monkeypatch.setattr(dnf_state, "_machine", lambda: "aarch64")
    put(root, "/etc/yum/vars/releasever", "7Server\n", 500)
    put(root, "/var/lib/yum/uuid", "abc")
    expansion = yum_state._Expansion({}, "7")
    assert expansion.releasever == "7Server"
    assert expansion.basearch == "aarch64"
    assert expansion.values["arch"] == "aarch64"
    assert expansion.values["uuid"] == "abc"
    assert expansion.expand("$releasever") == "7Server"
    assert expansion.config_time(100, "https://h/$releasever/") == 500
    assert expansion.config_time(900, "https://h/$releasever/$nofile/") == 900
    assert expansion.config_time(None, "https://h/") is None


def test_expansion_with_unlistable_vars_dates_nothing_naming_one(root, monkeypatch):
    """Y22: a variable the source names may be a file the agent cannot see."""
    monkeypatch.setattr(yum_state, "_variables", lambda: None)
    expansion = yum_state._Expansion({}, None)
    assert expansion.releasever is None
    assert expansion.config_time(100, "https://h/$releasever/") is None
    assert expansion.config_time(100, "https://h/") == 100


def test_machine_basearch(monkeypatch):
    for machine, basearch in (
        ("x86_64", "x86_64"),
        ("aarch64", "aarch64"),
        ("i686", None),
    ):
        monkeypatch.setattr(dnf_state, "_machine", lambda m=machine: m)
        assert yum_state._machine_basearch() == basearch


def test_read_uuid(root, monkeypatch):
    assert yum_state._read_uuid({}) is None
    put(root, "/srv/yum/uuid", "u")
    assert yum_state._read_uuid({"persistdir": "/srv/yum"}) == "u"
    _refuse_reading(monkeypatch, "/srv/yum/uuid")
    assert yum_state._read_uuid({"persistdir": "/srv/yum"}) is yum_state._UNREADABLE


def test_an_unreadable_uuid_a_section_name_uses_cuts_the_list(root, monkeypatch):
    """r51/outside-voice#5: /var/lib/yum/uuid there but not readable: a
    section named after $uuid fails yum's charset unexpanded, so the list
    is cut rather than shipped short as complete."""
    host(root, monkeypatch, REPO_FILE + "[custom-$uuid]\nbaseurl=https://u.example/\n")
    put(root, "/var/lib/yum/uuid", "abc")
    _refuse_reading(monkeypatch, "/var/lib/yum/uuid")
    payload = read(FakeReader(answers()))
    assert payload["status"] == "ok"
    assert [r["id"] for r in payload["repositories"]] == ["base"]
    assert payload["truncated"]["repositories"] is True


def test_a_missing_uuid_cuts_nothing(root, monkeypatch):
    host(root, monkeypatch, REPO_FILE + "[custom-$uuid]\nbaseurl=https://u.example/\n")
    payload = read(FakeReader(answers()))
    assert payload["truncated"]["repositories"] is False


@pytest.mark.parametrize(
    "repo_id,name,sent",
    [
        # An id and a name that yum-config-manager makes.
        (
            "packages.example.test_team_el7",
            "added from: https://packages.example.test/team/el7",
            "packages.example.test",
        ),
        ("team", "Packages", "Packages"),
    ],
)
def test_an_unknown_id_is_sent_as_a_mark(repo_id, name, sent, real_labels):
    made = yum_state._Repo(repo_id, name)
    made.baseurls = ["https://packages.example.test/team/el7"]
    config = dnf_state._Config({}, {}, {}, True)
    row = yum_state._repository_row(made, config, {}, None, 0, {})
    # The key keeps the repository's own id: the row the server knows is the same.
    assert row["key"] == dnf_state.repository_key(repo_id, made.source)
    assert (row["id"], row["name"]) == (f"({row['key'][:8]})", sent)
    # An address the agent cannot read gives neither its host nor its scheme.
    made.baseurls = ["team://packages/x@packages.example.test/el7"]
    row = yum_state._repository_row(made, config, {}, None, 0, {})
    assert (row["host"], row["scheme"]) == (None, None)


def test_a_repository_s_key_does_not_move_when_yum_first_fetches_it(root, monkeypatch):
    """Y6: one expansion whether or not the listing shows it."""
    host(root, monkeypatch)
    before = rows(read(FakeReader(answers(listed=listing()))))["base"]
    after = rows(read(FakeReader(answers())))["base"]
    assert before["has_metadata"] is False and after["has_metadata"] is True
    assert before["key"] == after["key"]
    assert before["key"] == dnf_state.repository_key(
        "base", "https://vault.centos.org/centos/7/os/x86_64/"
    )


def test_a_suffix_other_than_the_expansion_is_logged_and_the_expansion_wins(
    root, monkeypatch
):
    """Y21: the listing's suffix only cross-checks the expansion."""
    host(root, monkeypatch)
    lines = []
    monkeypatch.setattr(yum_state, "log", lambda msg, level="info": lines.append(msg))
    payload = read(
        FakeReader(answers(listed=listing(block("base/7Server/x86_64", "B"))))
    )
    assert payload["repositories"][0]["releasever"] == "7"
    assert any("another releasever" in line for line in lines)


def test_that_line_says_the_mark_of_an_unknown_id(root, monkeypatch, real_labels):
    """What the payload sends, not the id yum-config-manager made."""
    made = "vault.example.com_centos_7_os"
    source = "https://vault.example.com/centos/$releasever/os"
    host(root, monkeypatch, f"[{made}]\nname=added from: x\nbaseurl={source}\n")
    monkeypatch.setattr(yum_state, "_missing_cache", lambda cache_dir, repo_id: False)
    lines = []
    monkeypatch.setattr(yum_state, "log", lambda msg, level="info": lines.append(msg))
    payload = read(FakeReader(answers(listed=listing(block(f"{made}/7Server", "B")))))
    (line,) = [line for line in lines if "another releasever" in line]
    (row,) = payload["repositories"]
    assert f"lists {row['id']} with" in line and "vault" not in line
    assert re.fullmatch(r"\([0-9a-f]{8}\)", row["id"])


# --- The cache as its source's (Y5, Y22, Y35, R4, R6) ----------------------------


def test_the_cookie_is_the_confirmation_never_repomd_s_mtime(root, monkeypatch):
    """Y5: confirmed_age_s is the cookie's age; date is the timestamp."""
    host(root, monkeypatch)
    row = rows(read(FakeReader(answers())))["base"]
    assert row["confirmed_age_s"] == 600
    assert row["date"] == dnf_state._iso(NOW - 86400)
    assert row["metadata_expire_s"] == 21600


def test_a_repo_file_edited_to_another_source_sends_no_metadata(root, monkeypatch):
    """Y22: the cache is named by id alone; an edit after the last fetch and
    the last confirmation leaves a cache that is not the new source's."""
    host(root, monkeypatch, conf_mtime=NOW - 300)
    row = rows(read(FakeReader(answers())))["base"]
    assert row["has_metadata"] is False
    assert row["date"] is None and row["confirmed_age_s"] is None


def test_metadata_published_before_the_edit_fetched_after_counts_by_ctime(
    root, monkeypatch
):
    """Y35: repomd.xml's mtime (the source's Last-Modified) predates the
    edit, its ctime (the download) does not; the cookie is gone."""
    ctimes = host(root, monkeypatch, conf_mtime=NOW - 5000)
    os.remove(os.path.join(str(root), CACHE.lstrip("/"), "base/cachecookie"))
    ctimes[f"{CACHE}/base/repomd.xml"] = NOW - 4000
    row = rows(read(FakeReader(answers())))["base"]
    assert row["has_metadata"] is True
    assert row["date"] == dnf_state._iso(NOW - 86400)
    # Y7: counted metadata without a cookie, the refresh signal's trace.
    assert row["confirmed_age_s"] is None


def test_a_confirmation_after_the_edit_counts_an_older_download(root, monkeypatch):
    """Y35: the two are judged apart; the cookie's mtime counts alone."""
    ctimes = host(root, monkeypatch, conf_mtime=NOW - 5000)
    ctimes[f"{CACHE}/base/repomd.xml"] = NOW - 6000
    row = rows(read(FakeReader(answers())))["base"]
    assert row["has_metadata"] is True and row["confirmed_age_s"] == 600


def test_an_unlisted_configured_repository_reads_no_metadata(root, monkeypatch):
    """R4: has_metadata false, date null, expire from its configuration, the
    cookie only when it counts."""
    host(root, monkeypatch, REPO_FILE + "metadata_expire=2h\n")
    row = rows(read(FakeReader(answers(listed=listing()))))["base"]
    assert row["has_metadata"] is False and row["date"] is None
    assert row["confirmed_age_s"] == 600
    assert row["metadata_expire_s"] == 7200


def test_an_unlisted_repository_takes_yum_conf_s_metadata_expire(root, monkeypatch):
    """yum's metadata_expire of [main] is the default of a section without
    one: an unlisted repository's expire comes from yum.conf, not 6 h."""
    # Added by the /gstack-ship coverage audit (YUM.1).
    # Value: protects=an unlisted repo's metadata_expire_s falls back to
    # yum.conf [main]; fails_when=the [main] fallback is dropped (6 h sent);
    # why_new=only a section-level metadata_expire was tested; seam=none;
    # no_claim=yum's own SecondsOption parsing (parse_seconds unit-tested)
    host(root, monkeypatch)
    put(
        root,
        "/etc/yum.conf",
        "[main]\ncachedir=/var/cache/yum/$basearch/$releasever\n"
        "metadata_expire=90m\n",
        NOW - 9500,
    )
    row = rows(read(FakeReader(answers(listed=listing()))))["base"]
    assert row["metadata_expire_s"] == 5400


def test_the_configuration_time_is_the_mtime_never_the_ctime(root, monkeypatch):
    """R6: a .repo file's ctime moves on a chown, a chmod or a relabel;
    only its mtime dates the configuration."""
    host(root, monkeypatch)
    path = os.path.join(str(root), "etc/yum.repos.d/CentOS-Base.repo")
    os.chmod(path, 0o600)  # ctime now, mtime kept
    assert rows(read(FakeReader(answers())))["base"]["has_metadata"] is True


def test_known_false_acceptance_a_repo_file_replaced_by_a_package_update(
    root, monkeypatch
):
    """R6's named limit: rpm keeps the package's mtime on the new .repo
    file, older than the old source's last fetch, so the old cache counts
    for the new source until yum's next root run."""
    host(
        root,
        monkeypatch,
        REPO_FILE.replace("vault.centos.org", "new.example.org"),
        conf_mtime=NOW - 99999,
    )
    row = rows(read(FakeReader(answers())))["base"]
    assert row["host"] == "new.example.org"
    assert row["has_metadata"] is True


def test_known_false_acceptance_a_ctime_change_with_no_fetch(root, monkeypatch):
    """Y35's named limit: a chown or relabel of the old repomd.xml after the
    edit makes it count for the new source."""
    ctimes = host(root, monkeypatch, conf_mtime=NOW - 300)
    os.remove(os.path.join(str(root), CACHE.lstrip("/"), "base/cachecookie"))
    ctimes[f"{CACHE}/base/repomd.xml"] = NOW - 10  # a relabel, no fetch
    assert rows(read(FakeReader(answers())))["base"]["has_metadata"] is True


def test_a_cleaned_cache_reads_no_metadata(root, monkeypatch):
    """Y7: `yum clean all` keeps the directories, removes the files: no
    metadata, no cookie (unknown, never 'never fetched' by itself)."""
    host(root, monkeypatch)
    for name in ("repomd.xml", "cachecookie"):
        os.remove(os.path.join(str(root), CACHE.lstrip("/"), "base", name))
    row = rows(read(FakeReader(answers(listed=listing()))))["base"]
    assert row["has_metadata"] is False and row["confirmed_age_s"] is None


def test_an_unreadable_repomd_reads_no_metadata(root, monkeypatch):
    host(root, monkeypatch)
    real = apt_state._read_file

    def read_file(path, limit):
        return None if path.endswith("repomd.xml") else real(path, limit)

    monkeypatch.setattr(apt_state, "_read_file", read_file)
    assert rows(read(FakeReader(answers())))["base"]["has_metadata"] is False


def test_an_undated_configuration_counts_nothing(root, monkeypatch):
    host(root, monkeypatch, REPO_FILE.replace("$basearch", "$basearch$secret"))
    monkeypatch.setattr(yum_state, "_variables", lambda: None)
    row = rows(read(FakeReader(answers())))["base"]
    assert row["has_metadata"] is False and row["confirmed_age_s"] is None


def test_ctime_and_regular(root):
    path = put(root, "/f", "x")
    st = os.stat(path)
    assert yum_state._ctime(path, st) == st.st_ctime
    assert yum_state._regular(path).st_size == 1
    assert yum_state._regular(os.path.dirname(path)) is None
    assert yum_state._regular(path + ".missing") is None


def test_a_listing_only_repository(root, monkeypatch):
    """A repository yum lists and no .repo file names (a plugin's): its
    source as listed, no owner, yum.conf's time as its configuration's."""
    host(root, monkeypatch)
    for sub in ("gen", "packages"):
        mkdir(root, f"{CACHE}/plugin/{sub}")
    put(root, f"{CACHE}/plugin/repomd.xml", repomd(NOW - 50), NOW - 50)
    text = listing(
        block("base/7/x86_64", "CentOS-7 - Base"),
        block(
            "plugin",
            "Plugin repo",
            "https://p.example.com/x/",
            expire="60 second(s) (last: Unknown)",
        ),
        block("mirrored", "Mirrored", None)
        + [("Repo-mirrors", "https://m.example.com/list")],
    )
    repos = rows(read(FakeReader(answers(listed=text))))
    assert repos["plugin"]["host"] == "p.example.com"
    assert repos["plugin"]["release_package"] is None
    assert repos["plugin"]["has_metadata"] is True
    assert repos["plugin"]["metadata_expire_s"] == 60
    assert repos["mirrored"]["url_kind"] == "mirrorlist"
    assert repos["mirrored"]["host"] == "m.example.com"


def test_a_listing_only_repository_older_than_yum_conf_reads_no_metadata(
    root, monkeypatch
):
    """A listing-only repository's configuration is yum.conf: a cache older
    than yum.conf's last change is not counted as its source's (Y22)."""
    # Added by the /gstack-ship coverage audit (YUM.1).
    # Value: protects=Y22 for a repo no .repo file names (its config time is
    # yum.conf's mtime); fails_when=that config time is dropped or zeroed, so
    # a stale cache counts; why_new=the listing-only test had a fresh cache
    # only; seam=none; no_claim=a real plugin repository (listing faked)
    host(root, monkeypatch)
    for sub in ("gen", "packages"):
        mkdir(root, f"{CACHE}/plugin/{sub}")
    put(root, f"{CACHE}/plugin/repomd.xml", repomd(NOW - 9600), NOW - 9600)
    put(root, f"{CACHE}/plugin/cachecookie", b"", NOW - 9600)
    text = listing(
        block("base/7/x86_64", "CentOS-7 - Base"),
        block("plugin", "Plugin repo", "https://p.example.com/x/"),
    )
    row = rows(read(FakeReader(answers(listed=text))))["plugin"]
    assert row["has_metadata"] is False
    assert row["date"] is None and row["confirmed_age_s"] is None


# --- The read (Y4, Y40, Y48, Y49) ------------------------------------------------


def test_a_full_read(root, monkeypatch):
    host(root, monkeypatch)
    payload = read(FakeReader(answers()))
    assert payload["status"] == "ok" and payload["manager"] == "yum"
    assert payload["os"] == {"id": "centos", "version_id": "7"}
    assert payload["basearch"] == "x86_64" and payload["tz"] == "UTC"
    assert payload["checks"] == {"enabled": False, "run_id": None, "age_s": None}
    assert payload["truncated"] == {"repositories": False, "reboot_pkgs": False}
    assert "subscription" not in payload
    row = payload["repositories"][0]
    assert row["name"] == "CentOS-7 - Base"
    assert row["release_package"] == "centos-release"
    assert row["client_certificate"] is False
    assert len(payload["hash"]) == 64


def test_an_unreadable_os_release_is_command_failed(monkeypatch):
    monkeypatch.setattr(dnf_state, "read_os_release", lambda: None)
    assert read(FakeReader({})) == {
        "status": "error",
        "reason": "command_failed",
        "manager": "yum",
    }


def test_collect_reads_the_opt_out_and_uses_the_bounded_reader(monkeypatch):
    seen = {}
    real = yum_state._collect

    def fake(reader, checks, run_checks, budget):
        seen.update(reader=reader, run_checks=run_checks, budget=budget)
        return {}

    monkeypatch.setattr(yum_state, "_collect", fake)
    yum_state.collect(None)
    assert isinstance(seen["reader"], dnf_state._Reader)
    assert seen["run_checks"] is None
    monkeypatch.setattr(apt_state, "checks_enabled", lambda: False)
    monkeypatch.setattr(dnf_state, "read_os_release", lambda: None)
    assert real(FakeReader({}), None, None, 1)["reason"] == "command_failed"


def test_an_unknown_stderr_line_cuts_the_list(root, monkeypatch):
    """Y40: rows written, nothing pruned; the ovl lines do not cut."""
    host(root, monkeypatch)
    assert read(FakeReader(answers(stderr=OVL)))["truncated"]["repositories"] is False
    payload = read(FakeReader(answers(stderr="File contains parsing errors\n")))
    assert payload["truncated"]["repositories"] is True
    assert payload["repositories"][0]["has_metadata"] is True


def test_an_unreadable_repo_file_cuts_the_list(root, monkeypatch):
    """Y40."""
    host(root, monkeypatch)
    put(root, "/etc/yum.repos.d/zz-secret.repo", "[s]\n")
    real = dnf_state._ini
    monkeypatch.setattr(
        dnf_state,
        "_ini",
        lambda path: None if path.endswith("zz-secret.repo") else real(path),
    )
    payload = read(FakeReader(answers()))
    assert payload["truncated"]["repositories"] is True
    assert [r["id"] for r in payload["repositories"]] == ["base"]


def test_past_the_cap_the_list_is_cut(root, monkeypatch):
    """Y23, E30: the first 64 by id."""
    host(root, monkeypatch, REPO_FILE + "[zz]\nbaseurl=https://z/\nenabled=1\n")
    for sub in ("gen", "packages"):
        mkdir(root, f"{CACHE}/zz/{sub}")
    monkeypatch.setattr(yum_state, "MAX_REPOSITORIES", 1)
    payload = read(FakeReader(answers()))
    assert [r["id"] for r in payload["repositories"]] == ["base"]
    assert payload["truncated"]["repositories"] is True


def test_an_unreadable_yum_conf_reads_defaults_and_no_client_certificate(
    root, monkeypatch
):
    host(root, monkeypatch)
    os.remove(os.path.join(str(root), "etc/yum.conf"))
    payload = read(FakeReader(answers()))
    assert payload["status"] == "ok"
    assert payload["repositories"][0]["has_metadata"] is True


def test_subscription_on_rhel_reads_yum_s_plugin(root, monkeypatch):
    """The plugin's own enabled=0, plugins on in yum.conf
    (fix-check/outside-voice#4: not the global switch)."""
    _rhel(root, monkeypatch)
    put(root, yum_state.SUBMAN_PLUGIN_CONF, "[main]\nenabled=0\n")
    payload = read(FakeReader(answers()))
    assert payload["subscription"]["plugin_enabled"] is False
    assert payload["subscription"]["consumer_certificate"] == "absent"


UBI7_SUBMAN = os.path.join(
    os.path.dirname(__file__),
    "fixtures/yum_state/ubi7/files/etc/yum/pluginconf.d/subscription-manager.conf",
)


RHEL_YUM_CONF = "[main]\ncachedir=/var/cache/yum/$basearch/$releasever\nplugins=1\n"


def _rhel(root, monkeypatch, yum_conf=RHEL_YUM_CONF):
    """A RHEL 7 host whose yum.conf turns plugins on, as every recorded one
    does."""
    host(root, monkeypatch)
    put(root, "/etc/os-release", 'ID="rhel"\nVERSION_ID="7.9"\n')
    if yum_conf is None:
        os.remove(os.path.join(str(root), "etc/yum.conf"))
    else:
        put(root, "/etc/yum.conf", yum_conf, NOW - 9500)


def test_subscription_plugin_as_recorded_on_ubi_7(root, monkeypatch):
    """The one recorded RHEL 7 files (UBI 7's yum.conf, plugins=1, and its
    plugin configuration, enabled=1): yum loads it."""
    with open(os.path.join(os.path.dirname(UBI7_SUBMAN), "../../yum.conf")) as f:
        _rhel(root, monkeypatch, f.read())
    with open(UBI7_SUBMAN) as f:
        put(root, yum_state.SUBMAN_PLUGIN_CONF, f.read())
    payload = read(FakeReader(answers()))
    assert payload["subscription"]["plugin_enabled"] is True


@pytest.mark.parametrize("text", ["[main]\n", "[main]\ndisable_system_repos=0\n"])
def test_subscription_plugin_without_enabled_is_off_on_yum(root, monkeypatch, text):
    """yum 3's plugins.py reads `enabled` as BoolOption(False): a
    configuration without the key loads no plugin (dnf's rule differs)."""
    _rhel(root, monkeypatch)
    put(root, yum_state.SUBMAN_PLUGIN_CONF, text)
    payload = read(FakeReader(answers()))
    assert payload["subscription"]["plugin_enabled"] is False


def test_subscription_plugin_without_its_conf_is_off_on_yum(root, monkeypatch):
    """yum loads a plugin only when its configuration exists."""
    _rhel(root, monkeypatch)
    payload = read(FakeReader(answers()))
    assert payload["subscription"]["plugin_enabled"] is False


@pytest.mark.parametrize(
    "yum_conf, plugin",
    [
        # r51/outside-voice#9: yum 3 loads no plugin unless [main] says so.
        (RHEL_YUM_CONF.replace("plugins=1", "plugins=0"), False),
        (RHEL_YUM_CONF.replace("plugins=1\n", ""), False),
        # No yum.conf: yum's defaults, plugins off.
        (None, False),
        (RHEL_YUM_CONF, True),
        (RHEL_YUM_CONF.replace("plugins=1", "plugins=yes"), True),
    ],
)
def test_subscription_plugin_needs_yum_s_plugins_switch(
    root, monkeypatch, yum_conf, plugin
):
    _rhel(root, monkeypatch, yum_conf)
    put(root, yum_state.SUBMAN_PLUGIN_CONF, "[main]\nenabled=1\n")
    payload = read(FakeReader(answers()))
    assert payload["subscription"]["plugin_enabled"] is plugin


def test_subscription_plugin_with_yum_conf_unreadable_is_unknown(root, monkeypatch):
    _rhel(root, monkeypatch)
    put(root, yum_state.SUBMAN_PLUGIN_CONF, "[main]\nenabled=1\n")
    _refuse_reading(monkeypatch, "etc/yum.conf")
    payload = read(FakeReader(answers()))
    assert payload["subscription"]["plugin_enabled"] is None


def test_subscription_plugin_reads_yum_conf_as_the_read_found_it(root, monkeypatch):
    """fix-check/outside-voice#3: the plugins decision takes yum.conf's
    absence from the consistent read, never from a later look: an
    unreadable yum.conf removed after the read stays unknown."""
    _rhel(root, monkeypatch)
    put(root, yum_state.SUBMAN_PLUGIN_CONF, "[main]\nenabled=1\n")
    _refuse_reading(monkeypatch, "etc/yum.conf")
    real = yum_state._consistent_read

    def consistent_read(reader):
        state = real(reader)
        os.remove(os.path.join(str(root), "etc/yum.conf"))
        return state

    monkeypatch.setattr(yum_state, "_consistent_read", consistent_read)
    payload = read(FakeReader(answers()))
    assert payload["subscription"]["plugin_enabled"] is None


def test_subscription_plugin_conf_unreadable_is_unknown_on_yum(root, monkeypatch):
    _rhel(root, monkeypatch)
    put(root, yum_state.SUBMAN_PLUGIN_CONF, "[main]\nenabled=1\n")
    _refuse_reading(monkeypatch, "subscription-manager.conf")
    payload = read(FakeReader(answers()))
    assert payload["subscription"]["plugin_enabled"] is None


def test_a_client_certificate_repository(root, monkeypatch):
    host(root, monkeypatch, REPO_FILE + "sslclientcert=/etc/pki/entitlement/1.pem\n")
    payload = read(FakeReader(answers()), run_checks=True)
    row = payload["repositories"][0]
    assert row["client_certificate"] is True
    assert row["check"]["detail"] == "client_certificate"


def test_a_failed_command_is_its_error(root, monkeypatch):
    host(root, monkeypatch)
    reader = FakeReader(answers(**{LISTING: dnf_state.DnfStateError("timeout")}))
    assert read(reader) == {"status": "error", "reason": "timeout", "manager": "yum"}


def test_a_read_that_moves_twice_is_busy(root, monkeypatch):
    """The read between two snapshots; one retry, then busy."""
    host(root, monkeypatch)
    counter = iter(range(100))
    monkeypatch.setattr(yum_state, "_snapshot", lambda watched: next(counter))
    reader = FakeReader(answers())
    assert read(reader) == {"status": "error", "reason": "busy", "manager": "yum"}
    assert reader.calls.count(LISTING) == 2


def test_a_moved_cache_directory_costs_one_read_not_the_retry(root, monkeypatch):
    """The first snapshot watches the guessed cache directory; a read that
    names another (releasever unknown before it) is read again once."""
    host(root, monkeypatch)
    provides = iter(["", "centos-release|7\n"] + ["centos-release|7\n"] * 10)
    base = answers()

    class Reader(FakeReader):
        def run(self, argv):
            if " ".join(argv) == WHATPROVIDES:
                self.calls.append(WHATPROVIDES)
                return (0, next(provides), "")
            return super().run(argv)

    reader = Reader(base)
    payload = read(reader)
    assert payload["status"] == "ok"
    assert payload["repositories"][0]["has_metadata"] is True
    assert reader.calls.count(LISTING) == 2


def test_the_cache_is_read_between_the_two_snapshots(root, monkeypatch):
    """O3: the cache evidence (cookie, repomd.xml) is read before the second
    snapshot, so a yum run meanwhile is a move, never a mixed row."""
    host(root, monkeypatch)
    events = []
    snapshot, read_cache = yum_state._snapshot, yum_state._read_cache

    def snap(watched):
        events.append("snapshot")
        return snapshot(watched)

    def cache(repo, cache_dir):
        events.append("cache")
        return read_cache(repo, cache_dir)

    monkeypatch.setattr(yum_state, "_snapshot", snap)
    monkeypatch.setattr(yum_state, "_read_cache", cache)
    assert read(FakeReader(answers()))["status"] == "ok"
    assert events == ["snapshot", "cache", "snapshot"]


def test_snapshot_watches_yum_conf(root, monkeypatch):
    put(root, "/etc/yum.conf", "[main]\n", 100)
    watched = (CACHE, ("/etc/yum.repos.d",))
    before = yum_state._snapshot(watched)
    put(root, "/etc/yum.conf", "[main]\ncachedir=/x\n", 200)
    assert yum_state._snapshot(watched) != before


# --- The reboot (Y12, Y49) ------------------------------------------------------


def test_reboot_by_yum_s_list_and_btime(root, monkeypatch):
    host(root, monkeypatch)
    extra = {
        QA: (
            0,
            "kernel|x86_64|3.10.0-1.el7|%d\n"
            "kernel|x86_64|3.10.0-2.el7|%d\n"
            "glibc|x86_64|2.17-2.el7|%d\n"
            "bash|x86_64|4.2-1.el7|%d\n" % (NOW - 7200, NOW - 60, NOW - 30, NOW - 10),
            "",
        )
    }
    reboot = read(FakeReader(answers(**extra)))["reboot"]
    assert reboot["required"] is True
    assert reboot["pkgs"] == ["glibc", "kernel"]
    assert reboot["since_age_s"] == 60
    assert reboot["container"] is None
    assert reboot["kernel"]["owner"]["evr"] == "3.10.0-1.el7"
    assert sorted(reboot["kernel"]["installed"]) == ["3.10.0-1.el7", "3.10.0-2.el7"]


def test_reboot_in_a_container_reads_no_kernel(root, monkeypatch):
    host(root, monkeypatch)
    monkeypatch.setattr(apt_state, "_container", lambda: "docker")
    reader = FakeReader(answers())
    reboot = read(reader)["reboot"]
    assert reboot["container"] == "docker" and reboot["kernel"] is None
    assert not any("/boot/" in call for call in reader.calls)


def test_reboot_unknown_without_rpm_or_btime(root, monkeypatch):
    """Y49: null when it could not be read, nothing refused."""
    host(root, monkeypatch)
    assert read(FakeReader(answers(**{QA: (1, "", "")})))["reboot"] is None
    put(root, "/proc/stat", "cpu 1\n")
    assert read(FakeReader(answers()))["reboot"] is None


def test_reboot_pkgs_cut_at_the_cap(root, monkeypatch):
    host(root, monkeypatch)
    monkeypatch.setattr(yum_state, "MAX_REBOOT_PKGS", 1)
    extra = {QA: (0, "kernel|x86_64|1-1|%d\nglibc|x86_64|1-1|%d\n" % (NOW, NOW), "")}
    payload = read(FakeReader(answers(**extra)))
    assert payload["reboot"]["pkgs"] == ["glibc"]
    assert payload["truncated"]["reboot_pkgs"] is True


# --- The checks (A1, Y8, Y23, R5) ----------------------------------------------


def target(**attrs):
    base = {
        "key": "k",
        "url": "https://m.example.com/list",
        "kind": "mirrorlist",
        "detail": None,
        "proxy": None,
        "verify": True,
        "compared": NOW - 86400,
        "variables": {"basearch": "x86_64"},
    }
    base.update(attrs)
    return base


def config(repos=None, readable=True):
    return dnf_state._Config({}, repos or {}, {}, readable)


def yrepo(repo_id="r", **attrs):
    r = yum_state._Repo(repo_id, "R")
    r.date = NOW - 86400
    for k, v in attrs.items():
        setattr(r, k, v)
    return r


def test_check_targets():
    repos = [
        yrepo("cert"),
        yrepo(
            "meta",
            metalink="https://mirrors.fedoraproject.org/metalink?repo=epel-7&arch=x86_64&x=1",
        ),
        yrepo("base", baseurls=["file:///media/", "https://b.example.com/os/"]),
        yrepo("plain", baseurls=["http://p.example.com/", "file:///m/"]),
        yrepo("list", mirrorlist="https://m.example.com/list"),
        yrepo("none"),
        yrepo("unknown", baseurls=["https://u.example.com/"]),
    ]
    rows_ = [{"key": r.id, "client_certificate": r.id == "cert"} for r in repos]
    conf = config({r.id: {} for r in repos if r.id != "unknown"})
    targets = {t["key"]: t for t in yum_state.check_targets(repos, rows_, conf, {})}
    assert targets["cert"]["detail"] == "client_certificate"
    assert targets["meta"]["kind"] == "metalink"
    assert targets["meta"]["url"] == (
        "https://mirrors.fedoraproject.org/metalink?arch=x86_64&repo=epel-7"
    )
    assert (targets["base"]["kind"], targets["base"]["url"]) == (
        "repomd",
        "https://b.example.com/os/repodata/repomd.xml",
    )
    assert (
        targets["plain"]["detail"] == "plain_http" and targets["plain"]["url"] is None
    )
    assert targets["list"]["kind"] == "mirrorlist"
    assert targets["none"]["detail"] == "no_url"
    assert targets["unknown"]["detail"] == "config_unreadable"


def test_check_targets_not_checkable_options():
    repos = [yrepo("r", baseurls=["https://r.example.com/"])]
    conf = config({"r": {"username": "u"}})
    [t] = yum_state.check_targets(
        repos, [{"key": "r", "client_certificate": False}], conf, {}
    )
    assert t["detail"] == "credentials" and t["url"] is None


def fetcher(answers_):
    calls = []

    def fetch(url, headers, proxy, remaining, verify, key):
        calls.append(url)
        answer = answers_[url]
        if isinstance(answer, BaseException):
            raise answer
        return answer

    return fetch, calls


def test_fetch_list_follows_a_same_host_https_redirect(monkeypatch):
    fetch, calls = fetcher(
        {
            "https://m.example.com/list": (302, {"location": "/list2"}, b"", True),
            "https://m.example.com/list2": (200, {}, b"https://a/\n", True),
        }
    )
    monkeypatch.setattr(apt_state, "_bounded_fetch", fetch)
    assert yum_state._fetch_list(target(), 1e18, None) == ("https://a/\n", True, 11)


@pytest.mark.parametrize(
    "location",
    [
        "http://m.example.com/x",
        "https://other.example.com/x",
        "https://u:p@m.example.com/x",
        "/x?q=1",
    ],
)
def test_fetch_list_refuses_a_redirect_elsewhere(monkeypatch, location):
    fetch, _calls = fetcher(
        {"https://m.example.com/list": (301, {"location": location}, b"", True)}
    )
    monkeypatch.setattr(apt_state, "_bounded_fetch", fetch)
    result = yum_state._fetch_list(target(), 1e18, None)
    assert (result["outcome"], result["reason"], result["status"]) == (
        "error",
        "redirect",
        301,
    )


def test_fetch_list_too_many_redirects(monkeypatch):
    fetch, calls = fetcher(
        {"https://m.example.com/list": (302, {"location": "/list"}, b"", True)}
    )
    monkeypatch.setattr(apt_state, "_bounded_fetch", fetch)
    result = yum_state._fetch_list(target(), 1e18, None)
    assert result["reason"] == "redirect"
    assert len(calls) == dnf_state.MAX_REDIRECTS + 1


def test_fetch_list_failures(monkeypatch):
    """R5: a failing mirror-list fetch takes dnf's error outcomes."""
    for answer, expected in (
        ((404, {}, b"", True), ("http_error", None)),
        (apt_state.CheckFailure("dns"), ("error", "dns")),
        (apt_state.FetchStalled(), ("skipped", "stalled")),
    ):
        fetch, _calls = fetcher({"https://m.example.com/list": answer})
        monkeypatch.setattr(apt_state, "_bounded_fetch", fetch)
        result = yum_state._fetch_list(target(), 1e18, None)
        assert (result["outcome"], result["reason"]) == expected
    fetch, _calls = fetcher(
        {"https://m.example.com/list": apt_state.CheckFailure("timeout")}
    )
    monkeypatch.setattr(apt_state, "_bounded_fetch", fetch)
    assert yum_state._fetch_list(target(), 1e18, None)["reason"] == "timeout"
    # The run's remainder cut it: a budget skip.
    assert yum_state._fetch_list(target(), 1e18, 1e17)["reason"] == "budget"


def test_fetch_list_past_its_deadline(monkeypatch):
    monkeypatch.setattr(yum_state.time, "monotonic", lambda: 100.0)
    assert yum_state._fetch_list(target(), 50, None)["reason"] == "timeout"
    assert yum_state._fetch_list(target(), 50, 40)["reason"] == "budget"


def test_first_mirror():
    variables = {"basearch": "x86_64"}
    text = "# comment\n\nhttp://plain/\nhttps://m/$ARCH/\nhttps://n/\n"
    assert yum_state._first_mirror(text, True, variables) == (
        "https://m/x86_64/repodata/repomd.xml"
    )
    # A cut body's last line may be cut: not read.
    assert yum_state._first_mirror("http://a/\nhttps://cut", False, variables) is None
    # A whole body's last line is read with or without its newline.
    assert yum_state._first_mirror("http://a/\nhttps://b/", True, variables) == (
        "https://b/repodata/repomd.xml"
    )
    # O9: unless the newline after it was read.
    assert yum_state._first_mirror("http://a/\nhttps://b/\n", False, variables) == (
        "https://b/repodata/repomd.xml"
    )
    assert yum_state._first_mirror("", False, variables) is None
    # Added by the /gstack-ship coverage audit (YUM.1).
    # Value: protects=a mirror list line is read stripped (indented comment
    # skipped, surrounding blanks dropped); fails_when=the strip is removed and
    # the URL keeps spaces; why_new=no test had blanks around a line;
    # seam=none; no_claim=a real mirror list server (body given inline)
    assert yum_state._first_mirror(
        "  # indented comment\n  https://s/$ARCH/  \n", True, variables
    ) == ("https://s/x86_64/repodata/repomd.xml")


def test_check_repository_a_mirror_list(monkeypatch):
    """Y8: the list fetched now, then its first HTTPS mirror's repomd.xml."""
    fetch, _calls = fetcher(
        {"https://m.example.com/list": (200, {}, b"https://a.example.com/\n", True)}
    )
    monkeypatch.setattr(apt_state, "_bounded_fetch", fetch)
    monkeypatch.setattr(yum_state.time, "monotonic", lambda: 100.0)
    seen = {}

    def dnf_check(t, now, run_deadline=None, check_deadline=None):
        seen.update(t, check_deadline=check_deadline)
        return "checked"

    monkeypatch.setattr(dnf_state, "check_repository", dnf_check)
    assert yum_state.check_repository(target(), NOW, 1e18) == "checked"
    assert (seen["url"], seen["kind"]) == (
        "https://a.example.com/repodata/repomd.xml",
        "repomd",
    )
    # O8: the mirror's repomd.xml within the list's own per-check deadline.
    assert seen["check_deadline"] == 100.0 + dnf_state.CHECK_TIMEOUT
    assert yum_state.check_repository(target(kind="repomd"), NOW) == "checked"
    assert seen["check_deadline"] is None


def test_dnf_s_check_honours_a_caller_s_check_deadline(monkeypatch):
    """O8: past the given check deadline nothing is fetched; dnf's own
    calls pass none (CHECK_TIMEOUT from now, as before)."""
    fetch, calls = fetcher({})
    monkeypatch.setattr(apt_state, "_bounded_fetch", fetch)
    monkeypatch.setattr(dnf_state.time, "monotonic", lambda: 100.0)
    repomd = {**target(kind="repomd"), "url": "https://a.example.com/repomd.xml"}
    result = dnf_state.check_repository(repomd, NOW, None, 99.0)
    assert (result["outcome"], result["reason"]) == ("error", "timeout")
    assert calls == []


def test_check_repository_a_list_without_an_https_mirror(monkeypatch):
    """R5: no_mirror (dnf's word); a list cut before one is truncated."""
    for body, whole, expected in (
        (b"http://a/\n", True, ("skipped", "not_checkable", "no_mirror")),
        (b"http://a/\nhttps://b", False, ("rejected", "truncated", None)),
    ):
        fetch, _calls = fetcher({"https://m.example.com/list": (200, {}, body, whole)})
        monkeypatch.setattr(apt_state, "_bounded_fetch", fetch)
        result = yum_state.check_repository(target(), NOW)
        assert (result["outcome"], result["reason"], result["detail"]) == expected
    fetch, _calls = fetcher({"https://m.example.com/list": (500, {}, b"", True)})
    monkeypatch.setattr(apt_state, "_bounded_fetch", fetch)
    assert yum_state.check_repository(target(), NOW)["outcome"] == "http_error"


def test_a_list_the_run_s_budget_cut_is_a_budget_skip(monkeypatch):
    """dnf's rule (and apt's, #407): a list cut short of CHECK_READ_BYTES
    when the run's remainder was the check's deadline is the agent's cut,
    never the repository's; a list cut at the read cap, or under the check's
    own timeout, still reads truncated."""
    # Added by the /gstack-ship review (YUM.1, p1/red-team#3).
    # Value: protects=a budget-cut mirror list not blamed on the repository;
    # fails_when=the run-deadline test is dropped (rejected sent) or the
    # size test is dropped (a capped list read as a budget skip);
    # why_new=only a timed-out fetch was a budget skip; seam=_bounded_fetch;
    # no_claim=the size of the follow-up repomd fetch (dnf's own rule)
    small = b"http://a/\nhttps://b"
    capped = b"http://a/\n" * (apt_state.CHECK_READ_BYTES // 10 + 1)
    soon = time.monotonic() + 1
    for body, run_deadline, expected in (
        (small, soon, ("skipped", "budget")),
        (capped, soon, ("rejected", "truncated")),
        (small, 1e18, ("rejected", "truncated")),
        (small, None, ("rejected", "truncated")),
    ):
        fetch, _calls = fetcher({"https://m.example.com/list": (200, {}, body, False)})
        monkeypatch.setattr(apt_state, "_bounded_fetch", fetch)
        result = yum_state.check_repository(target(), NOW, run_deadline)
        assert (result["outcome"], result["reason"]) == expected


def test_checked_turns_an_exception_into_protocol(monkeypatch):
    def boom(t, now, run_deadline):
        raise ValueError("remote garbage")

    monkeypatch.setattr(yum_state, "check_repository", boom)
    assert yum_state._checked(target(), None)["reason"] == "protocol"


def test_repository_checks_run(monkeypatch):
    monkeypatch.setattr(apt_state, "_new_run_id", lambda: "r" * 32)
    monkeypatch.setattr(
        yum_state, "_checked", lambda t, deadline: {"outcome": "answered"}
    )
    checks = yum_state.RepositoryChecks()
    targets = [target(key="a"), target(key="b", url=None, detail="plain_http")]
    checks.run(targets, budget=100)
    assert checks.results["a"] == {"outcome": "answered"}
    assert checks.results["b"]["detail"] == "plain_http"
    assert checks.run_id == "r" * 32 and checks.ran_at is not None
    checks.run([target(key="c")], budget=0)
    assert checks.results["c"]["reason"] == "budget"
    monkeypatch.setattr(dnf_state, "MAX_CHECKS", 1)
    checks.run(targets, budget=100)
    assert list(checks.results) == ["a"]


def test_a_read_with_checks(root, monkeypatch):
    """Y23: checks and their run id; a check run only when due."""
    host(root, monkeypatch)
    fetch, calls = fetcher(
        {
            "https://vault.centos.org/centos/7/os/x86_64/repodata/repomd.xml": (
                200,
                {},
                repomd(NOW - 86400).encode(),
                True,
            )
        }
    )
    monkeypatch.setattr(apt_state, "_bounded_fetch", fetch)
    checks = yum_state.RepositoryChecks()
    payload = read(FakeReader(answers()), checks, run_checks=True)
    assert payload["checks"]["enabled"] is True
    assert payload["checks"]["run_id"] == "0" * 32
    assert payload["repositories"][0]["check"]["outcome"] == "answered"
    again = read(FakeReader(answers()), checks, run_checks=True)
    assert len(calls) == 1
    assert again["repositories"][0]["check"] == payload["repositories"][0]["check"]
    # A run never made (not due, no run yet): no age.
    idle = yum_state.RepositoryChecks()
    idle.due = lambda targets: False
    assert read(FakeReader(answers()), idle, run_checks=True)["checks"]["age_s"] is None
    off = read(FakeReader(answers()), checks, run_checks=False)
    assert off["checks"]["enabled"] is False and checks.results == {}


# --- The hash (E31) ---------------------------------------------------------------


def test_the_hash_covers_sources_never_ages(root, monkeypatch):
    host(root, monkeypatch)
    first = read(FakeReader(answers()))
    monkeypatch.setattr(dnf_state, "_now", lambda: NOW + 600)
    later = read(FakeReader(answers()))
    assert later["hash"] == first["hash"]
    assert later["repositories"][0]["confirmed_age_s"] == 1200
    put(root, f"{CACHE}/base/cachecookie", b"", NOW + 500)
    assert read(FakeReader(answers()))["hash"] != first["hash"]
    put(root, "/proc/stat", "btime %d\n" % (NOW - 100))
    assert read(FakeReader(answers()))["hash"] != first["hash"]


def test_payload_is_json(root, monkeypatch):
    host(root, monkeypatch)
    json.dumps(read(FakeReader(answers())))


def test_module_is_inert_without_its_key():
    """The worker asks `requested` of every reader; a namespace stand-in."""
    assert yum_state.requested(types.SimpleNamespace()) is False


def test_an_unknown_releasever_is_an_error_read(root, monkeypatch):
    """O2: the agent's rpm query for system-release(releasever) failed and
    no vars file sets it: the read is an error, never every repository
    disabled under a literal $releasever with new keys."""
    host(root, monkeypatch)
    failed = answers()
    failed[WHATPROVIDES] = (1, "", "error: rpmdb open failed\n")
    # What the listing would answer with every repository disabled.
    failed[" ".join(yum_state.listing_argv(["base"]))] = failed[LISTING]
    reader = FakeReader(failed)
    payload = read(reader)
    assert payload == {"status": "error", "reason": "command_failed", "manager": "yum"}
    assert not [c for c in reader.calls if c.startswith("yum ")]
    # Set by a vars file: read as before.
    put(root, "/etc/yum/vars/releasever", "7\n")
    assert read(FakeReader(failed))["status"] == "ok"


def test_an_unknown_releasever_nothing_names_is_read(root, monkeypatch):
    """O2: neither the cache directory nor a source names $releasever."""
    host(
        root,
        monkeypatch,
        "[base]\nname=Base\nbaseurl=https://vault.centos.org/centos/7/os/x86_64/\n",
    )
    put(
        root,
        "/etc/yum.conf",
        "[main]\ncachedir=/var/cache/yum/$basearch/7\n",
        NOW - 9500,
    )
    failed = answers()
    failed[WHATPROVIDES] = (1, "", "error\n")
    assert read(FakeReader(failed))["status"] == "ok"


def test_an_unknown_releasever_a_source_names_is_an_error_read(root, monkeypatch):
    """O2: a cache directory without $releasever, a source naming it."""
    host(root, monkeypatch)
    put(
        root,
        "/etc/yum.conf",
        "[main]\ncachedir=/var/cache/yum/$basearch/7\n",
        NOW - 9500,
    )
    failed = answers()
    failed[WHATPROVIDES] = (1, "", "error\n")
    assert read(FakeReader(failed))["reason"] == "command_failed"


def test_an_unknown_releasever_a_section_name_names_is_an_error_read(root, monkeypatch):
    """p3/outside-voice#4: a section [custom-$releasever] with a literal
    source; unexpanded, its id fails yum's charset and would be dropped
    before the check: O2's command_failed, never an ok read without it."""
    host(
        root,
        monkeypatch,
        "[base]\nname=Base\nbaseurl=https://vault.centos.org/centos/7/os/x86_64/\n",
    )
    put(
        root,
        "/etc/yum.conf",
        "[main]\ncachedir=/var/cache/yum/x86_64/7\n",
        NOW - 9500,
    )
    put(
        root,
        "/etc/yum.repos.d/custom.repo",
        "[custom-$releasever]\nbaseurl=https://h/custom/\nenabled=1\n",
        NOW - 9000,
    )
    failed = answers()
    failed[WHATPROVIDES] = (1, "", "error\n")
    reader = FakeReader(failed)
    assert read(reader)["reason"] == "command_failed"
    assert not [c for c in reader.calls if c.startswith("yum ")]


def test_an_unknown_releasever_the_cache_directory_names_is_an_error_read(
    root, monkeypatch
):
    """O2: no source names $releasever, yum's default cache directory does."""
    host(
        root,
        monkeypatch,
        "[base]\nname=Base\nbaseurl=https://vault.centos.org/centos/7/os/x86_64/\n",
    )
    put(root, "/etc/yum.conf", "[main]\n", NOW - 9500)
    failed = answers()
    failed[WHATPROVIDES] = (1, "", "error\n")
    failed[" ".join(yum_state.listing_argv(["base"]))] = failed[LISTING]
    assert read(FakeReader(failed))["reason"] == "command_failed"


AL2_REPO = (
    "[amzn2-core]\nname=Amazon Linux 2 core repository\n"
    "mirrorlist=https://amazonlinux.$awsregion.$awsdomain/$releasever/core/"
    "latest/$basearch/mirror.list\nenabled=1\n"
)


LITERAL_REPO = (
    "[base]\nname=CentOS 7 Base\n"
    "baseurl=https://vault.centos.org/centos/7/os/x86_64/\nenabled=1\n"
)


def _literal_cachedir(root):
    put(root, "/etc/yum.conf", f"[main]\ncachedir={CACHE}\n", NOW - 9500)


def test_an_unlistable_vars_directory_cuts_a_list_naming_a_variable(root, monkeypatch):
    """red-team#1: /etc/yum/vars there but not listable, so any variable a
    configuration line names may be a file yum reads (O4's rule)."""
    host(root, monkeypatch, LITERAL_REPO.replace("vault.centos.org", "$awsregion.h"))
    _literal_cachedir(root)
    monkeypatch.setattr(yum_state, "_variables", lambda: None)
    payload = read(FakeReader(answers()))
    assert payload["status"] == "ok"
    assert payload["truncated"]["repositories"] is True


def test_an_unlistable_vars_directory_cuts_nothing_naming_none(root, monkeypatch):
    host(root, monkeypatch, LITERAL_REPO)
    _literal_cachedir(root)
    monkeypatch.setattr(yum_state, "_variables", lambda: None)
    payload = read(FakeReader(answers()))
    assert payload["truncated"]["repositories"] is False


def test_an_unlistable_vars_directory_and_the_default_cachedir_cut_the_list(
    root, monkeypatch
):
    """The default cache directory names $basearch and $releasever."""
    host(root, monkeypatch, LITERAL_REPO)
    put(root, "/etc/yum.conf", "[main]\n", NOW - 9500)
    monkeypatch.setattr(yum_state, "_variables", lambda: None)
    payload = read(FakeReader(answers()))
    assert payload["truncated"]["repositories"] is True
    (base,) = payload["repositories"]
    assert base["has_metadata"] is False
    assert base["confirmed_age_s"] is None


@pytest.mark.parametrize(
    "conf, cut",
    [
        ("[main]\n", True),
        ("[main]\ncachedir=/var/cache/yum/$basearch/$releasever\n", True),
        (f"[main]\ncachedir={CACHE}\n", False),
    ],
)
def test_an_unreadable_variable_the_cache_directory_names_cuts_the_list(
    root, monkeypatch, conf, cut
):
    """host-core#1: the effective cache directory (yum.conf's cachedir, else
    the default) naming an unreadable variable cuts the list, as a source
    naming one does (O4)."""
    host(root, monkeypatch, LITERAL_REPO)
    put(root, "/etc/yum.conf", conf, NOW - 9500)
    put(root, "/etc/yum/vars/basearch", "x86_64\n")
    _refuse_reading(monkeypatch, "vars/basearch")
    payload = read(FakeReader(answers()))
    assert payload["status"] == "ok"
    assert payload["truncated"]["repositories"] is cut
    # r51/outside-voice#4: the built-in basearch stands in for the vars file
    # root's yum reads, so the expanded directory is a guess: no cache
    # evidence from it.
    (base,) = payload["repositories"]
    assert base["has_metadata"] is not cut
    assert (base["confirmed_age_s"] is None) is cut
    assert (base["date"] is None) is cut


def _refuse_reading(monkeypatch, suffix):
    read_file = apt_state._read_file
    monkeypatch.setattr(
        apt_state,
        "_read_file",
        lambda path, limit: None if path.endswith(suffix) else read_file(path, limit),
    )


def test_an_unreadable_variable_a_source_names_cuts_the_list(root, monkeypatch):
    """O4: yum (root) reads /etc/yum/vars/awsregion, the agent cannot: the
    repository naming it counts no cache and the list is cut."""
    host(root, monkeypatch, REPO_FILE.replace("vault.centos.org", "$awsregion.example"))
    put(root, "/etc/yum/vars/awsregion", "us-east-1\n")
    put(root, "/etc/yum/vars/other", "x\n")
    _refuse_reading(monkeypatch, "awsregion")
    payload = read(FakeReader(answers()))
    assert payload["truncated"]["repositories"] is True
    base = rows(payload)["base"]
    assert base["has_metadata"] is False and base["confirmed_age_s"] is None


def test_an_unreadable_variable_nothing_names_cuts_nothing(root, monkeypatch):
    host(root, monkeypatch)
    put(root, "/etc/yum/vars/other", "x\n")
    _refuse_reading(monkeypatch, "other")
    payload = read(FakeReader(answers()))
    assert payload["truncated"]["repositories"] is False
    assert rows(payload)["base"]["has_metadata"] is True


@pytest.mark.parametrize(
    "where",
    ["[$hidden]\nbaseurl=https://h/\nenabled=1\n", "[x]\nenabled=$hidden\n"],
)
def test_an_unreadable_variable_in_any_line_cuts_the_list(root, monkeypatch, where):
    """O4: a section name or an option naming it may hide a repository."""
    host(root, monkeypatch, REPO_FILE + where)
    put(root, "/etc/yum/vars/hidden", "v\n")
    _refuse_reading(monkeypatch, "hidden")
    reply = answers()
    # The new section has no cache: yum is asked without it.
    for disabled in (["x"], ["$hidden"]):
        reply[" ".join(yum_state.listing_argv(disabled))] = reply[LISTING]
    assert read(FakeReader(reply))["truncated"]["repositories"] is True


@pytest.mark.parametrize(
    "machine,cpuinfo,arch",
    [
        ("x86_64", "processor\t: 0\nvendor_id\t: GenuineIntel\n", "ia32e"),
        # The first vendor_id line decides.
        ("x86_64", "vendor_id\t: GenuineIntel\nvendor_id\t: AuthenticAMD\n", "ia32e"),
        ("x86_64", "processor\t: 0\nvendor_id\t: AuthenticAMD\n", "amd64"),
        ("x86_64", "vendor_id\t: Authentic AMD\n", "amd64"),
        ("x86_64", "vendor_id\t: HygonGenuine\n", "x86_64"),
        ("x86_64", "vendor_id\t: HygonGenuine\nvendor_id\t: AuthenticAMD\n", "x86_64"),
        # A vendor_id line without its colon names no vendor.
        ("x86_64", "vendor_id GenuineIntel\n", "x86_64"),
        ("x86_64", "vendor_id\n", "x86_64"),
        ("x86_64", "processor\t: 0\n", "x86_64"),
        ("aarch64", None, "aarch64"),
    ],
)
def test_arch_is_yum_s_canonical_arch(root, monkeypatch, machine, cpuinfo, arch):
    """native#3: yum's $arch is rpmUtils' getCanonArch, by the cpuinfo
    vendor on x86_64 (the first vendor_id line)."""
    monkeypatch.setattr(dnf_state, "_machine", lambda: machine)
    if cpuinfo is not None:
        put(root, yum_state.PROC_CPUINFO, cpuinfo)
    assert yum_state._canon_arch() == arch


def test_an_unreadable_cpuinfo_is_an_unreadable_arch(root, monkeypatch):
    """native#3 as O4: no /proc/cpuinfo, $arch unknown; a repository naming
    it counts no cache and cuts the list; a vars file named arch wins."""
    monkeypatch.setattr(dnf_state, "_machine", lambda: "x86_64")
    assert yum_state._canon_arch() is yum_state._UNREADABLE
    host(root, monkeypatch, REPO_FILE.replace("$basearch/", "$arch/"))
    payload = read(FakeReader(answers()))
    assert payload["truncated"]["repositories"] is True
    assert rows(payload)["base"]["has_metadata"] is False
    put(root, "/etc/yum/vars/arch", "x86_64\n")
    payload = read(FakeReader(answers()))
    assert payload["truncated"]["repositories"] is False
    assert rows(payload)["base"]["has_metadata"] is True


def test_a_yum_conf_that_cannot_be_read_cuts_the_list(root, monkeypatch):
    """O6: its repositories and reposdir unknown; a missing one is yum's
    defaults, read whole."""
    host(root, monkeypatch)
    _refuse_reading(monkeypatch, "/etc/yum.conf")
    payload = read(FakeReader(answers()))
    assert payload["status"] == "ok"
    assert payload["truncated"]["repositories"] is True
    # fix-check/outside-voice#2: its cachedir unknown too, the default
    # directory a guess: no cache evidence from it.
    base = rows(payload)["base"]
    assert base["has_metadata"] is False
    assert base["confirmed_age_s"] is None


def test_a_missing_yum_conf_is_yum_s_defaults(root, monkeypatch):
    host(root, monkeypatch)
    os.unlink(os.path.join(str(root), "etc/yum.conf"))
    payload = read(FakeReader(answers()))
    assert payload["status"] == "ok"
    assert payload["truncated"]["repositories"] is False
    assert rows(payload)["base"]["has_metadata"] is True


def test_a_hidden_repo_file_is_not_read(root, monkeypatch):
    """native#2: yum's glob('*.repo') skips a hidden name."""
    host(root, monkeypatch)
    put(
        root,
        "/etc/yum.repos.d/.hidden.repo",
        "[hidden]\nbaseurl=https://h/\nenabled=1\n",
    )
    payload = read(FakeReader(answers()))
    assert "hidden" not in rows(payload)


def test_parse_seconds_past_a_float_is_rejected():
    """native#5: finite before the unit, infinite after it."""
    assert yum_state.parse_seconds("1e308d", 1) is None
    assert yum_state.parse_seconds("1e300", 1) == int(1e300)


def test_every_cacheless_repository_is_disabled_past_the_row_cap(root, monkeypatch):
    """P1's bound protects the argv, not the rows: 65 cacheless repositories
    are all disabled (one argv element each), while the payload carries 64
    rows and the list is cut."""
    many = "".join(f"[r{i:02d}]\nbaseurl=https://r{i}/\nenabled=1\n" for i in range(65))
    host(root, monkeypatch, REPO_FILE + many)
    disabled = [f"r{i:02d}" for i in range(65)]
    reader = FakeReader(answers(disabled=disabled))
    payload = read(reader)
    call = listing_call(reader)
    assert call == " ".join(yum_state.listing_argv(disabled))
    assert call.count("--disablerepo=") == 65
    assert payload["status"] == "ok"
    assert len(payload["repositories"]) == yum_state.MAX_REPOSITORIES == 64
    assert payload["truncated"]["repositories"] is True


def test_at_most_max_disabled_repositories_are_disabled(root, monkeypatch):
    """Past MAX_DISABLED (512) the cacheless ones stay enabled and yum
    decides: its exit 1 is the error read, never a short list."""
    many = "".join(
        f"[r{i:03d}]\nbaseurl=https://r{i}/\nenabled=1\n" for i in range(513)
    )
    host(root, monkeypatch, REPO_FILE + many)
    disabled = [f"r{i:03d}" for i in range(512)]
    reader = FakeReader(answers(disabled=disabled, rc=1, listed=""))
    payload = read(reader)
    call = listing_call(reader)
    assert call == " ".join(yum_state.listing_argv(disabled))
    assert call.count("--disablerepo=") == yum_state.MAX_DISABLED == 512
    assert "--disablerepo=r512" not in call
    assert payload["status"] == "error"
    assert payload["reason"] == "yum_failed"


# p3/outside-voice#5: an option with no value followed by an indented
# continuation, which makes RawConfigParser raise AttributeError on Python
# 3.10-3.12 (#451); 3.13 raises MultilineContinuationError, a
# configparser.Error.
CRASHING_INI = "[x]\nfoo\n  bar\n"


def test_a_repo_file_the_parser_raises_on_cuts_the_list(root, monkeypatch):
    host(root, monkeypatch)
    put(root, "/etc/yum.repos.d/bad.repo", CRASHING_INI)
    payload = read(FakeReader(answers()))
    assert payload["status"] == "ok"
    assert [r["id"] for r in payload["repositories"]] == ["base"]
    assert payload["truncated"]["repositories"] is True


def test_a_yum_conf_the_parser_raises_on_cuts_the_list(root, monkeypatch):
    host(root, monkeypatch)
    put(root, "/etc/yum.conf", "[main]\n" + CRASHING_INI, NOW - 9500)
    payload = read(FakeReader(answers()))
    assert payload["status"] == "ok"
    assert payload["truncated"]["repositories"] is True
    assert rows(payload)["base"]["has_metadata"] is False


def test_a_plugin_conf_the_parser_raises_on_is_unknown(root, monkeypatch):
    _rhel(root, monkeypatch)
    put(root, yum_state.SUBMAN_PLUGIN_CONF, "[main]\nenabled=1\n" + CRASHING_INI)
    payload = read(FakeReader(answers()))
    assert payload["subscription"]["plugin_enabled"] is None


def test_dnf_s_ini_reads_that_file_as_unreadable(root):
    """#451: dnf's _ini now reads it as unreadable too, whatever the Python
    (r51/outside-voice#8 on 3.13, AttributeError caught on 3.10-3.12)."""
    put(root, "/etc/x.repo", CRASHING_INI)
    assert dnf_state._ini("/etc/x.repo") is None
    assert (
        dnf_state._subscription({"ID": "rhel"}, "/etc/x.repo")["plugin_enabled"] is None
    )
    assert dnf_state._ini_or_none("/etc/x.repo") is None


def test_ini_or_none_reads_any_parser_crash_as_unreadable(monkeypatch):
    """The guard itself, on every Python: whatever _ini raises reads None."""

    def crash(path):
        raise AttributeError("x")

    monkeypatch.setattr(dnf_state, "_ini", crash)
    assert dnf_state._ini_or_none("/etc/x.repo") is None


def test_a_listing_without_its_total_is_parse_failed(root, monkeypatch):
    """p3/outside-voice#6: exit 0 with the header alone (a listing cut
    short) never reads as a host with no repository listed."""
    host(root, monkeypatch)
    cut = listing().replace("repolist: 0\n", "")
    payload = read(FakeReader(answers(listed=cut)))
    assert payload["status"] == "error"
    assert payload["reason"] == "parse_failed"
    whole_cut = listing(
        block("base/7/x86_64", "CentOS-7 - Base", "https://vault.centos.org/")
    ).replace("repolist: 0\n", "")
    payload = read(FakeReader(answers(listed=whole_cut)))
    assert payload["reason"] == "parse_failed"


def test_a_genuine_empty_listing_is_read(root, monkeypatch):
    host(root, monkeypatch)
    payload = read(FakeReader(answers(listed="repolist: 0\n")))
    assert payload["status"] == "ok"
    assert payload["repositories"][0]["id"] == "base"
    assert payload["repositories"][0]["has_metadata"] is False
