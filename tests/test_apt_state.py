"""Unit tests for fivenines_agent/apt_state.py (agent #347).

The end-to-end payloads are pinned by tests/test_apt_state_contract.py, which
replays recorded apt output through the collector; these tests cover each
rule and failure path on its own.
"""

import hashlib
import json
import os
import subprocess
import sys
import threading
import time
from email.utils import formatdate
from unittest import mock
from urllib.parse import urlsplit

import pytest
import requests
from urllib3.exceptions import NameResolutionError

from fivenines_agent import apt_state
from fivenines_agent.signal_flag import SignalFlag

# apt_state reads a Debian-family host (apt, dpkg, /proc/locks, os.uname,
# device numbers): on Windows the agent only ever posts {status:
# "unavailable"} (no apt-get), covered by tests/test_agent_apt_state.py.
pytestmark = pytest.mark.skipif(
    sys.platform == "win32", reason="apt_state reads Debian-family hosts"
)

# --- helpers ------------------------------------------------------------------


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


def completed(rc=0, stdout="", stderr=""):
    return subprocess.CompletedProcess(
        [], rc, stdout=stdout.encode(), stderr=stderr.encode()
    )


class FakeReader:
    """A _Reader answering by argv; an exception value is raised."""

    def __init__(self, answers):
        self.answers = answers
        self.calls = []

    def run(self, argv):
        key = " ".join(argv)
        self.calls.append(key)
        answer = self.answers[key]
        if isinstance(answer, Exception):
            raise answer
        return answer


DPKG = "dpkg-query -W -f " + apt_state._DPKG_FORMAT
KERNELS = "dpkg-query -S /boot/vmlinuz-*"
REL = "apt-get indextargets"
NOREL = "apt-get indextargets --no-release-info"
SIMULATE = "apt-get -s -o Debug::NoLocking=true -o quiet=1 dist-upgrade"
POLICY = "apt-cache policy"


def target(base, meta, repo, filename, **extra):
    record = {
        "MetaKey": meta,
        "Base-URI": base,
        "Repo-URI": repo,
        "Filename": filename,
        "Release": "bookworm",
        "Component": "main",
        "Identifier": "Packages",
        "Architecture": "amd64",
        "Created-By": "Packages",
    }
    record.update(extra)
    return "".join(f"{k}: {v}\n" for k, v in record.items() if v is not None)


# --- small helpers ------------------------------------------------------------


def test_path_is_identity_at_the_real_root(monkeypatch):
    monkeypatch.setattr(apt_state, "_ROOT", "/")
    assert apt_state._path("/etc/timezone") == "/etc/timezone"


def test_path_roots_under_the_test_root(root):
    assert apt_state._path("/etc/timezone") == os.path.join(str(root), "etc/timezone")


def test_scrub():
    assert apt_state._scrub(None) is None
    assert apt_state._scrub("") is None
    assert apt_state._scrub("a\x00b") == "ab"
    assert apt_state._scrub("x" * 300) == "x" * 256


def test_age_never_negative():
    assert apt_state._age(110, 100) == 0
    assert apt_state._age(40.5, 100) == 59


def test_now_is_the_wall_clock():
    assert abs(apt_state._now() - time.time()) < 5


def test_iso_date():
    assert apt_state._iso_date(None) is None
    assert apt_state._iso_date("") is None
    assert apt_state._iso_date("not a date") is None
    assert (
        apt_state._iso_date("Sat, 11 Jul 2026 10:16:37 UTC") == "2026-07-11T10:16:37Z"
    )
    assert (
        apt_state._iso_date("Wed, 26 Aug 2026 19:56:10 +0200") == "2026-08-26T17:56:10Z"
    )
    # -0000 is "no zone information": read as UTC.
    assert (
        apt_state._iso_date("Sat, 11 Jul 2026 10:16:37 -0000") == "2026-07-11T10:16:37Z"
    )


def test_epoch():
    assert apt_state._epoch("1970-01-02T00:00:00Z") == 86400


def test_apt_requested():
    assert apt_state.apt_requested({"apt": True})
    assert apt_state.apt_requested({"apt": {"x": 1}})
    assert not apt_state.apt_requested({"apt": False})
    assert not apt_state.apt_requested({})
    assert not apt_state.apt_requested(None)


@pytest.mark.parametrize(
    "value,expected",
    [
        ("", True),
        ("on", True),
        ("off", False),
        ("0", False),
        (" FALSE ", False),
        ("no", False),
    ],
)
def test_checks_enabled(monkeypatch, value, expected):
    monkeypatch.setenv("APT_REPOSITORY_CHECKS", value)
    assert apt_state.checks_enabled() is expected


def test_checks_enabled_by_default(monkeypatch):
    monkeypatch.delenv("APT_REPOSITORY_CHECKS", raising=False)
    assert apt_state.checks_enabled()


def test_apt_available_looks_on_the_clean_path(monkeypatch):
    seen = {}

    def which(name, path=None):
        seen["args"] = (name, path)
        return "/usr/bin/apt-get"

    monkeypatch.setattr(apt_state.shutil, "which", which)
    monkeypatch.setattr(apt_state, "get_clean_env", lambda: {"PATH": "/usr/bin"})
    assert apt_state.apt_available()
    assert seen["args"] == ("apt-get", "/usr/bin")
    monkeypatch.setattr(apt_state.shutil, "which", lambda name, path=None: None)
    assert not apt_state.apt_available()


# --- _Reader ------------------------------------------------------------------


def test_reader_runs_with_the_clean_env_and_decodes(monkeypatch):
    seen = {}

    def run(argv, **kwargs):
        seen.update(kwargs)
        return subprocess.CompletedProcess(argv, 3, stdout=b"out\xff", stderr=b"err")

    monkeypatch.setattr(apt_state.subprocess, "run", run)
    assert apt_state._Reader().run(["x"]) == (3, "out\ufffd", "err")
    assert seen["env"]["LC_ALL"] == "C"
    assert seen["timeout"] == apt_state.COMMAND_TIMEOUT
    assert seen["capture_output"] is True


def test_reader_timeout_is_bounded_by_the_budget(monkeypatch):
    seen = {}

    def run(argv, **kwargs):
        seen.update(kwargs)
        return subprocess.CompletedProcess(argv, 0, stdout=b"", stderr=b"")

    monkeypatch.setattr(apt_state.subprocess, "run", run)
    apt_state._Reader(budget=5).run(["x"])
    assert seen["timeout"] <= 5 + 1e-6  # (now + 5) - now is rounded


def test_reader_refuses_past_its_deadline():
    with pytest.raises(apt_state.AptStateError) as e:
        apt_state._Reader(budget=-1).run(["x"])
    assert e.value.reason == "timeout"


def test_reader_maps_a_timeout(monkeypatch):
    def run(argv, **kwargs):
        raise subprocess.TimeoutExpired(argv, 1)

    monkeypatch.setattr(apt_state.subprocess, "run", run)
    with pytest.raises(apt_state.AptStateError) as e:
        apt_state._Reader().run(["x"])
    assert e.value.reason == "timeout"


def test_reader_maps_a_command_that_cannot_start(monkeypatch):
    def run(argv, **kwargs):
        raise FileNotFoundError(argv[0])

    monkeypatch.setattr(apt_state.subprocess, "run", run)
    with pytest.raises(apt_state.AptStateError) as e:
        apt_state._Reader().run(["x"])
    assert e.value.reason == "command_failed"


# --- parse_records ------------------------------------------------------------


def test_parse_records():
    text = "A: 1\nB: two\n  continued\nnoseparator\n\n\nA: 3\n"
    assert apt_state.parse_records(text) == [{"A": "1", "B": "two"}, {"A": "3"}]
    assert apt_state.parse_records("") == []


# --- apt configuration --------------------------------------------------------

SHELL = (
    "apt-config shell LISTS Dir::State::lists/d STATUS Dir::State::status/f "
    "SOURCELIST Dir::Etc::sourcelist/f SOURCEPARTS Dir::Etc::sourceparts/d "
    "ARCH APT::Architecture"
)
DIRS = {"LISTS": "/var/lib/apt/lists/", "STATUS": "/var/lib/dpkg/status"}
DUMP = "apt-config dump Acquire::http Acquire::https APT::Periodic"


def test_apt_dirs():
    reader = FakeReader(
        {
            SHELL: (
                0,
                "junk\nLISTS='/var/lib/apt/lists/'\nX='a\nY=a b\nSTATUS='/var/lib/dpkg/status'\n",
                "",
            )
        }
    )
    assert apt_state._apt_dirs(reader) == DIRS


def test_is_sources_path():
    dirs = dict(
        DIRS, SOURCELIST="/etc/apt/sources.list", SOURCEPARTS="/etc/apt/sources.list.d/"
    )
    assert apt_state.is_sources_path("/etc/apt/sources.list", dirs)
    assert apt_state.is_sources_path("/etc/apt/sources.list.d/a.list", dirs)
    assert apt_state.is_sources_path("/etc/apt/sources.list.d/", dirs)
    assert not apt_state.is_sources_path("/etc/apt/apt.conf.d/90proxy", dirs)
    assert not apt_state.is_sources_path(
        "/etc/apt/apt.conf.d/90proxy", dict(DIRS, SOURCELIST="/x")
    )
    # apt named neither: every warning counts.
    assert apt_state.is_sources_path("/etc/apt/apt.conf.d/90proxy", DIRS)


@pytest.mark.parametrize(
    "answer", [(100, "", "E: x"), (0, "LISTS='/var/lib/apt/lists/'\n", "")]
)
def test_apt_dirs_failures(answer):
    with pytest.raises(apt_state.AptStateError) as e:
        apt_state._apt_dirs(FakeReader({SHELL: answer}))
    assert e.value.reason == "apt_failed"


def test_apt_settings_lowercases_keys():
    out = 'Acquire::http "";\nAcquire::HTTP::Proxy "http://p:3128/";\nbroken line\n'
    assert apt_state._apt_settings(FakeReader({DUMP: (0, out, "")})) == {
        "acquire::http": "",
        "acquire::http::proxy": "http://p:3128/",
    }


def test_apt_settings_failure():
    with pytest.raises(apt_state.AptStateError):
        apt_state._apt_settings(FakeReader({DUMP: (1, "", "")}))


@pytest.mark.parametrize(
    "raw,expected",
    [
        (None, (False, 0)),
        ("", (False, 0)),
        ("0", (False, 0)),
        ("always", (True, 0)),
        ("1", (True, 86400)),
        ("2d", (True, 172800)),
        ("6h", (True, 21600)),
        ("30m", (True, 1800)),
        ("45s", (True, 45)),
        ("0d", (True, 0)),
        ("weekly", (None, None)),
        ("1\n2", (None, None)),
    ],
)
def test_parse_update_interval(raw, expected):
    assert apt_state.parse_update_interval(raw) == expected


# --- repository identity ------------------------------------------------------


def sha(text):
    return hashlib.sha256(text.encode()).hexdigest()


def test_identity_of_a_plain_suite():
    ident = apt_state.repository_identity(
        "https://deb.debian.org/debian/",
        "https://deb.debian.org/debian/dists/bookworm/",
    )
    assert ident.host == "deb.debian.org"
    assert ident.scheme == "https"
    assert ident.key_string == "deb.debian.org/debian/dists/bookworm"
    assert ident.key == sha("deb.debian.org/debian/dists/bookworm")
    assert ident.check_base == "https://deb.debian.org/debian/dists/bookworm/"
    assert ident.skip_detail is None


def test_identity_is_the_same_over_http_and_https():
    a = apt_state.repository_identity(
        "http://Deb.Debian.org/debian/", "http://Deb.Debian.org/debian/dists/bookworm/"
    )
    b = apt_state.repository_identity(
        "https://deb.debian.org:443/debian",
        "https://deb.debian.org:443/debian/dists/bookworm/",
    )
    assert a.key == b.key
    assert a.host == "deb.debian.org"


def test_identity_strips_userinfo_and_query_and_skips_the_check():
    repo = "https://user:pass@repo.example.com:8443/debian?token=abc/"
    ident = apt_state.repository_identity(repo, repo + "dists/bookworm/")
    assert ident.key_string == "repo.example.com:8443/debian/dists/bookworm"
    assert ident.skip_detail == "userinfo"
    assert ident.check_base is None
    repo = "https://repo.example.com/debian?token=abc/"
    assert apt_state.repository_identity(repo, repo + "dists/x/").skip_detail == "query"
    repo = "https://repo.example.com/debian#frag/"
    assert apt_state.repository_identity(repo, repo + "dists/x/").skip_detail == "query"


def test_identity_of_ipv6_and_ports():
    repo = "http://[2001:db8::1]:8080/debian/"
    ident = apt_state.repository_identity(repo, repo + "dists/bookworm/")
    assert ident.host == "2001:db8::1"
    assert ident.key_string == "[2001:db8::1]:8080/debian/dists/bookworm"
    assert ident.check_base == "http://[2001:db8::1]:8080/debian/dists/bookworm/"


@pytest.mark.parametrize(
    "release,sent",
    [
        ("bookworm-security", "bookworm-security"),
        ("x" * 63, "x" * 63),
        ("x" * 64, "(%s)" % hashlib.sha256(b"x" * 64).hexdigest()[:8]),
        ("x" * 70, "(%s)" % hashlib.sha256(b"x" * 64).hexdigest()[:8]),
        ("t" * 70 + "/", "(3a33722b)"),
        ("", None),
        (None, None),
    ],
)
def test_suite_label(release, sent):
    assert apt_state.suite_label(release) == sent


@pytest.mark.parametrize(
    "component,sent",
    [
        ("x" * 63, "x" * 63),
        ("x" * 64, None),
        ("x" * 65, None),
        ("x" * 64 + "/x", None),
        ("x" * 300, None),
        ("updates/main", "updates/main"),
    ],
)
def test_a_component_is_under_64_characters_whole(component, sent):
    assert apt_state.component_label(component) == sent


def test_a_long_host_is_sent_whole():
    host = ".".join(["mirror"] * 12) + ".example.test"
    assert len(host) > 64
    split = urlsplit(f"https://{host}/debian")
    assert apt_state.host_label(split) == host


def _labels():
    fixtures = os.path.join(os.path.dirname(__file__), "fixtures", "dnf_state")
    with open(os.path.join(fixtures, "repository_labels.json")) as f:
        return json.load(f)


def test_the_known_folders_are_the_table_s():
    """The server reads a copy of this table, and holds its own list to it."""
    assert sorted(apt_state.PLAIN_FOLDERS) == _labels()["plain_folders"]
    assert sorted(apt_state._RELEASES) == _labels()["releases"]


@pytest.mark.parametrize("case", _labels()["folders"], ids=lambda case: case["folder"])
def test_a_folder_is_sent_when_it_is_known_and_never_on_its_look(case):
    assert apt_state.suite_label(case["folder"]) == case["sent"]


def test_the_known_schemes_are_the_table_s():
    assert sorted(apt_state.SCHEMES) == _labels()["schemes"]
    for scheme in _labels()["schemes"]:
        assert apt_state.scheme_label(scheme.upper()) == scheme
    for other in ("team", "https ", "http+https", "", None):
        assert apt_state.scheme_label(other) is None


@pytest.mark.parametrize("case", _labels()["hosts"], ids=lambda case: case["host"])
def test_a_host_is_made_as_one(case):
    assert apt_state.is_host(case["host"]) is case["kept"]


@pytest.mark.parametrize("case", _labels()["words"], ids=lambda case: case["word"])
def test_a_suite_and_a_component_are_words(case):
    word = case["word"]
    mark = f"({hashlib.sha256(word.encode()).hexdigest()[:8]})"
    assert apt_state.component_label(word) == (word if case["kept"] else None)
    assert apt_state.suite_label(word) == (word if case["kept"] else mark)
    assert apt_state.component_label("") is None
    assert apt_state.component_label(None) is None


def test_identity_of_an_address_it_cannot_read():
    """Named by its scheme, and by nothing when that is not one we know; its key is
    still its own."""
    for repo, suite, host in (
        ("https://team/x@repo/debian/", "dists/sid/", "https"),
        ("https://team/debian/", "dists/x@repo/debian/sid/", "https"),
        ("https://repo/debian/", "dists/a:b/", "repo"),
        ("team+x://re%2fpo/debian/", "dists/sid/", None),
        ("team+file:/srv/debian/", "dists/sid/", None),
    ):
        ident = apt_state.repository_identity(repo, repo + suite)
        assert ident.host == host
        assert len(ident.key) == 64


def test_identity_of_a_flat_repository():
    repo = "https://packages.example.net/flat/"
    ident = apt_state.repository_identity(repo, repo + "./")
    assert ident.key_string == "packages.example.net/flat"
    assert ident.check_base == "https://packages.example.net/flat/"
    ident = apt_state.repository_identity(
        "https://p.example.net/sub/", "https://p.example.net/sub/dir/"
    )
    assert ident.key_string == "p.example.net/sub/dir"


def test_identity_of_hostless_schemes():
    repo = "mirror+file:/etc/apt/mirrors/debian.list/"
    ident = apt_state.repository_identity(repo, repo + "dists/bookworm/")
    assert ident.host == "mirror+file"
    assert ident.key_string == "mirror+file:/etc/apt/mirrors/debian.list/dists/bookworm"
    assert ident.skip_detail == "scheme"
    assert ident.check_base is None
    repo = "cdrom://[Debian GNU/Linux 12]/"
    ident = apt_state.repository_identity(repo, repo + "dists/bookworm/")
    assert ident.host == "cdrom"
    assert ident.key_string == "cdrom://[Debian GNU/Linux 12]/dists/bookworm"
    ident = apt_state.repository_identity("file:/srv/flat?x/", "file:/srv/flat?x/./")
    assert ident.key_string == "file:/srv/flat"


def test_identity_of_a_scheme_apt_reaches_otherwise():
    repo = "tor+https://onion.example.org/debian/"
    ident = apt_state.repository_identity(repo, repo + "dists/bookworm/")
    assert ident.host == "onion.example.org"
    assert ident.scheme == "tor+https"
    assert ident.key_string == "onion.example.org/debian/dists/bookworm"
    assert ident.skip_detail == "scheme"


@pytest.mark.parametrize(
    "repo,base",
    [
        ("https://a/x/", "https://b/x/dists/s/"),
        ("noscheme/", "noscheme/dists/s/"),
        (":/x/", ":/x/dists/s/"),
        ("http://h:99999/x/", "http://h:99999/x/dists/s/"),
        ("http:///x/", "http:///x/dists/s/"),
    ],
)
def test_identity_refuses_what_it_cannot_read(repo, base):
    assert apt_state.repository_identity(repo, base) is None


# --- release files ------------------------------------------------------------


def test_apt_quote_matches_apt():
    assert (
        apt_state._apt_quote("main_x/binary-amd64/Packages")
        == "main%5fx_binary-amd64_Packages"
    )
    assert apt_state._apt_quote("a b=c\u00e9") == "a%20b%3dc%c3%a9"


def test_release_prefix():
    assert (
        apt_state.release_prefix(
            "/var/lib/apt/lists/deb.debian.org_debian_dists_bookworm_main_binary-amd64_Packages",
            "main/binary-amd64/Packages",
        )
        == "/var/lib/apt/lists/deb.debian.org_debian_dists_bookworm_"
    )
    assert apt_state.release_prefix("/x/other", "main/binary-amd64/Packages") is None


def test_find_release_prefers_inrelease(root):
    put(root, "/l/p_Release")
    assert apt_state._find_release("/l/p_")[1] == "Release"
    put(root, "/l/p_InRelease")
    assert apt_state._find_release("/l/p_")[1] == "InRelease"
    os.makedirs(os.path.join(str(root), "l/q_InRelease"))
    assert apt_state._find_release("/l/q_") is None


SIGNED = """-----BEGIN PGP SIGNED MESSAGE-----
Hash: SHA256

Origin: Debian
Label: Debian
Date: Sat, 11 Jul 2026 10:16:37 UTC
Architectures: all amd64
SHA256:
 aaaa 12 main/binary-amd64/Packages
 bbbb 0 contrib/binary-amd64/Packages
 cccc x odd/line
 dddd 34 main/binary-amd64/Packages.xz
-----BEGIN PGP SIGNATURE-----

iQIz
-----END PGP SIGNATURE-----
"""


def test_parse_release_signed():
    fields, listed = apt_state.parse_release(SIGNED)
    assert fields["origin"] == "Debian"
    assert fields["date"] == "Sat, 11 Jul 2026 10:16:37 UTC"
    assert fields["sha256"] == ""
    assert listed == {
        "main/binary-amd64/Packages": 12,
        "contrib/binary-amd64/Packages": 0,
        "main/binary-amd64/Packages.xz": 34,
    }


def test_parse_release_unsigned_stops_at_a_blank_line():
    fields, listed = apt_state.parse_release("Origin: X\nnosep\n\nLabel: Y\n")
    assert fields == {"origin": "X"}
    assert listed == {}
    assert apt_state.parse_release("") == ({}, {})


def test_read_file(root):
    path = put(root, "/f", b"0123456789")
    assert apt_state._read_file(path, 4) == b"0123"
    assert apt_state._read_file(os.path.join(str(root), "missing"), 4) is None
    assert apt_state._read_file(str(root), 4) is None


def test_read_file_read_error(root, monkeypatch):
    path = put(root, "/f", b"x")

    def fstat(fd):
        raise OSError("io")

    monkeypatch.setattr(apt_state.os, "fstat", fstat)
    assert apt_state._read_file(path, 4) is None


def t(meta, arch="amd64", ident="Packages", created="Packages"):
    return {
        "MetaKey": meta,
        "Architecture": arch,
        "Identifier": ident,
        "Created-By": created,
    }


def test_target_expected():
    fields = {
        "architectures": "amd64 all",
        "no-support-for-architecture-all": "Packages",
    }
    listed = {
        "main/binary-amd64/Packages": 10,
        "contrib/binary-amd64/Packages": 0,
        "main/i18n/Translation-en.bz2": 5,
        "main/i18n/Translation-de.diff/Index": 5,
        "main/binary-all/Packages": 3,
    }
    assert apt_state.target_expected(t("main/binary-amd64/Packages"), fields, listed)
    assert not apt_state.target_expected(
        t("main/binary-i386/Packages", "i386"), fields, listed
    )
    assert not apt_state.target_expected(
        t("main/binary-all/Packages", "all"), fields, listed
    )
    assert not apt_state.target_expected(
        t("contrib/binary-amd64/Packages"), fields, listed
    )
    assert apt_state.target_expected(
        t("main/i18n/Translation-en", None, "Translations", "Translations"),
        fields,
        listed,
    )
    assert not apt_state.target_expected(
        t("main/i18n/Translation-de", None, "Translations", "Translations"),
        fields,
        listed,
    )
    # Unknown listing: counted.
    assert apt_state.target_expected(t("x/binary-amd64/Packages"), {}, None)
    # No Architectures field: any architecture.
    assert apt_state.target_expected(
        t("main/binary-i386/Packages", "i386"), {}, {"main/binary-i386/Packages": 1}
    )
    # "all" supported when the release does not say otherwise.
    assert apt_state.target_expected(
        t("main/binary-all/Packages", "all"),
        {"architectures": "all amd64"},
        {"main/binary-all/Packages": 1},
    )


# --- dpkg ---------------------------------------------------------------------


@pytest.mark.parametrize(
    "a,b,expected",
    [
        ("1.0", "1.0", 0),
        ("1.0", "1.1", -1),
        ("1.0~rc1", "1.0", -1),
        ("1:0.9", "2.0", 1),
        ("6.8.0-51.52", "6.8.0-49.49", 1),
        ("6.8.12-9", "6.8.12-10", -1),
        ("1.0a", "1.0", 1),
        ("1.0+b1", "1.0", 1),
        ("1.0-1", "1.0", 1),
        ("1.0.0", "1.0", 1),
        ("2.0-1ubuntu1", "2.0-1", 1),
        ("1.0~~", "1.0~", -1),
        ("1.0-a", "1.0-1", 1),
        ("1.01", "1.1", 0),
        ("1.0.a", "1.0-a", 1),
        ("x:1.0", "1.0", 0),
    ],
)
def test_compare_versions_matches_dpkg(a, b, expected):
    """Expected values are dpkg --compare-versions' (Debian 12, dpkg 1.21)."""
    result = apt_state.compare_versions(a, b)
    assert (result > 0) - (result < 0) == expected
    reverse = apt_state.compare_versions(b, a)
    assert (reverse > 0) - (reverse < 0) == -expected


def test_read_dpkg():
    out = (
        "installed\tinstall\tlibc6:amd64\tlibc6\tamd64\t2.36\n"
        "installed\tinstall\tlibc6:i386\tlibc6\ti386\t2.36\n"
        "garbage line\n"
    )
    out += "config-files\tdeinstall\told\told\tamd64\t1\n"
    packages, installed = apt_state._read_dpkg(FakeReader({DPKG: (0, out, "")}))
    assert packages["libc6:i386"] == ("installed", "install", "libc6", "i386", "2.36")
    assert packages["libc6"][3] == "amd64"
    # On disk only, arch-qualified as dpkg names them, sorted.
    assert installed == ["libc6:amd64", "libc6:i386"]
    with pytest.raises(apt_state.AptStateError) as e:
        apt_state._read_dpkg(FakeReader({DPKG: (2, "", "")}))
    assert e.value.reason == "dpkg_failed"


def test_held(monkeypatch):
    packages = {
        "b": ("installed", "hold", "b", "amd64", "1"),
        "a:i386": ("installed", "hold", "a", "i386", ""),
        "a": ("installed", "hold", "a", "amd64", "2"),
        "gone": ("config-files", "hold", "gone", "amd64", "1"),
        "free": ("installed", "install", "free", "amd64", "1"),
    }
    held, truncated = apt_state._held(packages)
    assert held == [
        {"name": "a", "arch": "amd64", "version": "2"},
        {"name": "a", "arch": "i386", "version": None},
        {"name": "b", "arch": "amd64", "version": "1"},
    ]
    assert truncated is False
    monkeypatch.setattr(apt_state, "MAX_HELD", 2)
    held, truncated = apt_state._held(packages)
    assert len(held) == 2 and truncated is True


def test_kernel_owners():
    out = (
        "linux-image-6.1.0-18-amd64: /boot/vmlinuz-6.1.0-18-amd64\n"
        "diversion by x from: /boot/vmlinuz-6.1.0-18-amd64\n"
        "a, b: /boot/vmlinuz-6.2\n"
        "c: /boot/config-6.2\n"
        "no separator\n"
        ", : /boot/vmlinuz-7\n"
    )
    assert apt_state._kernel_owners(FakeReader({KERNELS: (0, out, "")})) == [
        ("linux-image-6.1.0-18-amd64", "6.1.0-18-amd64"),
        ("a", "6.2"),
        ("b", "6.2"),
    ]
    assert apt_state._kernel_owners(FakeReader({KERNELS: (1, "", "no path")})) == []
    with pytest.raises(apt_state.AptStateError):
        apt_state._kernel_owners(FakeReader({KERNELS: (2, "", "")}))


def test_running_release_is_uname():
    assert apt_state._running_release() == os.uname().release


def test_kernel_facts(monkeypatch):
    monkeypatch.setattr(apt_state, "_running_release", lambda: "6.1.0-18-amd64")
    packages = {
        "k18": ("installed", "install", "k18", "amd64", "6.1.76-1"),
        "k20": ("installed", "install", "k20", "amd64", "6.1.85-1"),
        "k20b": ("installed", "install", "k20b", "amd64", "6.1.85-1"),
        "old": ("config-files", "deinstall", "old", "amd64", "6.1.0-1"),
        "noversion": ("half-installed", "install", "noversion", "amd64", ""),
    }
    owners = [
        ("k18", "6.1.0-18-amd64"),
        ("k20b", "6.1.0-20-rt-amd64"),
        ("k20b", "6.1.0-3-amd64"),
        ("k20", "6.1.0-20-amd64"),
        ("old", "6.1.0-1-amd64"),
        ("noversion", "9"),
        ("unknown", "9"),
    ]
    assert apt_state._kernel(owners, packages) == {
        "running": "6.1.0-18-amd64",
        "running_package": "k18",
        "running_package_installed": True,
        # k20b's rt-amd64 kernel is another flavour (#348); its 6.1.0-3-amd64,
        # listed first, ties k20 on version and k20 wins on release.
        "newest_installed": {
            "package": "k20",
            "version": "6.1.85-1",
            "release": "6.1.0-20-amd64",
        },
    }
    # Listed the other way round, the tying 6.1.0-3-amd64 comes after k20
    # and must still lose on release.
    reversed_owners = list(reversed(owners))
    assert apt_state._kernel(reversed_owners, packages)["newest_installed"] == {
        "package": "k20",
        "version": "6.1.85-1",
        "release": "6.1.0-20-amd64",
    }
    assert apt_state._kernel([], packages) == {
        "running": "6.1.0-18-amd64",
        "running_package": None,
        "running_package_installed": False,
        "newest_installed": None,
    }


# Value: protects=a kernel package dpkg lists as removed (config-files,
# not-installed) is neither the running package nor the newest installed;
# fails_when=the status filter in _kernel is dropped and a removed newer
# kernel reads as installed; why_new=test_kernel_facts' removed kernel is
# older and not running, so dropping the filter changed nothing; seam=none;
# no_claim=how dpkg-query -S lists owners of a removed package.
def test_kernel_ignores_removed_packages(monkeypatch):
    monkeypatch.setattr(apt_state, "_running_release", lambda: "6.9.0-amd64")
    packages = {
        "k18": ("installed", "install", "k18", "amd64", "6.1.76-1"),
        "gone": ("config-files", "deinstall", "gone", "amd64", "6.9.1-1"),
        "never": ("not-installed", "purge", "never", "amd64", "7.0-1"),
    }
    owners = [
        ("k18", "6.1.0-18-amd64"),
        ("gone", "6.9.0-amd64"),
        ("never", "7.0.0-amd64"),
    ]
    assert apt_state._kernel(owners, packages) == {
        "running": "6.9.0-amd64",
        "running_package": None,
        "running_package_installed": False,
        "newest_installed": {
            "package": "k18",
            "version": "6.1.76-1",
            "release": "6.1.0-18-amd64",
        },
    }


@pytest.mark.parametrize(
    "release, flavour",
    [
        ("6.1.0-28-amd64", "amd64"),
        ("6.1.0-28-rt-amd64", "rt-amd64"),
        ("6.1.0-28-cloud-arm64", "cloud-arm64"),
        ("5.10.0-0.deb10.16-amd64", "amd64"),
        ("6.10.6+bpo-amd64", "amd64"),
        ("6.12.38+deb13-amd64", "amd64"),
        ("6.12.9-amd64", "amd64"),
        ("6.8.0-45-generic", "generic"),
        ("6.8.0-45-generic-64k", "generic-64k"),
        ("6.8.0-45-lowlatency", "lowlatency"),
        ("5.15.0-1050-aws", "aws"),
        ("6.8.0-1012-raspi", "raspi"),
        ("6.8.12-4-pve", "pve"),
        ("5.15.158-2-pve", "pve"),
        ("6.6.31+rpt-rpi-v8", "rpi-v8"),
        ("6.6.31+rpt-rpi-2712", "rpi-2712"),
        ("6.1.0-rpi7-rpi-v8", "rpi-v8"),
        ("6.7-rc7-amd64", "amd64"),
        ("6.9.0-rc1", ""),
        ("6.9.0", ""),
        ("6.1.0-28-686-pae", "pae"),
        ("6.1.0-28-686", ""),
        ("6.6.63-current-rockchip64", "current-rockchip64"),
    ],
)
def test_flavour(release, flavour):
    assert apt_state._flavour(release) == flavour


def _kernel_rows(*rows):
    packages = {
        name: ("installed", "install", name, "arm64", version)
        for name, version, _release in rows
    }
    owners = [(name, release) for name, _version, release in rows]
    return owners, packages


# Value: protects=newest_installed names a kernel of the RUNNING flavour only
# (#348), null when the running release is its flavour's only one;
# fails_when=_kernel picks the newest of any flavour again (a Pi 5 running
# rpi-2712 read the rpi-v8 kernel as the newest); why_new=the APT.1 tests
# had no host with two flavours of the same version; seam=none;
# no_claim=which kernel the bootloader boots next.
def test_kernel_newest_within_the_running_flavour(monkeypatch):
    monkeypatch.setattr(apt_state, "_running_release", lambda: "6.6.51+rpt-rpi-2712")
    owners, packages = _kernel_rows(
        ("linux-image-6.6.51+rpt-rpi-2712", "1:6.6.51-1+rpt3", "6.6.51+rpt-rpi-2712"),
        ("linux-image-6.6.51+rpt-rpi-v8", "1:6.6.51-1+rpt3", "6.6.51+rpt-rpi-v8"),
        ("linux-image-6.6.62+rpt-rpi-v8", "1:6.6.62-1+rpt1", "6.6.62+rpt-rpi-v8"),
    )
    assert apt_state._kernel(owners, packages)["newest_installed"] is None
    owners, packages = _kernel_rows(
        ("linux-image-6.6.51+rpt-rpi-2712", "1:6.6.51-1+rpt3", "6.6.51+rpt-rpi-2712"),
        ("linux-image-6.6.62+rpt-rpi-v8", "1:6.6.62-1+rpt1", "6.6.62+rpt-rpi-v8"),
        ("linux-image-6.6.62+rpt-rpi-2712", "1:6.6.62-1+rpt1", "6.6.62+rpt-rpi-2712"),
    )
    assert apt_state._kernel(owners, packages)["newest_installed"] == {
        "package": "linux-image-6.6.62+rpt-rpi-2712",
        "version": "1:6.6.62-1+rpt1",
        "release": "6.6.62+rpt-rpi-2712",
    }


def test_kernel_newest_is_the_running_one_when_others_are_older(monkeypatch):
    monkeypatch.setattr(apt_state, "_running_release", lambda: "6.8.0-51-generic")
    owners, packages = _kernel_rows(
        ("linux-image-6.8.0-49-generic", "6.8.0-49.49", "6.8.0-49-generic"),
        ("linux-image-6.8.0-51-generic", "6.8.0-51.52", "6.8.0-51-generic"),
        ("linux-image-6.8.0-52-lowlatency", "6.8.0-52.53", "6.8.0-52-lowlatency"),
    )
    assert apt_state._kernel(owners, packages)["newest_installed"] == {
        "package": "linux-image-6.8.0-51-generic",
        "version": "6.8.0-51.52",
        "release": "6.8.0-51-generic",
    }


def test_kernel_flavour_spans_signed_and_legacy_packages(monkeypatch):
    """A flavour is the release's: an unsigned running PVE kernel, a signed
    newer one and a pve-kernel-5.15 are all 'pve'."""
    monkeypatch.setattr(apt_state, "_running_release", lambda: "6.8.12-4-pve")
    owners, packages = _kernel_rows(
        ("pve-kernel-5.15.158-2-pve", "5.15.158-2", "5.15.158-2-pve"),
        ("proxmox-kernel-6.8.12-4-pve", "6.8.12-4", "6.8.12-4-pve"),
        ("proxmox-kernel-6.8.12-9-pve-signed", "6.8.12-9", "6.8.12-9-pve"),
    )
    kernel = apt_state._kernel(owners, packages)
    assert kernel["running_package"] == "proxmox-kernel-6.8.12-4-pve"
    assert kernel["newest_installed"] == {
        "package": "proxmox-kernel-6.8.12-9-pve-signed",
        "version": "6.8.12-9",
        "release": "6.8.12-9-pve",
    }


def test_kernel_flavour_without_the_running_package(monkeypatch):
    """The running kernel's package is gone (purged): its flavour still comes
    from uname's release, so a newer kernel of it is still named."""
    monkeypatch.setattr(apt_state, "_running_release", lambda: "6.1.0-18-amd64")
    owners, packages = _kernel_rows(
        ("linux-image-6.1.0-28-amd64", "6.1.119-1", "6.1.0-28-amd64"),
        ("linux-image-6.1.0-30-rt-amd64", "6.1.124-1", "6.1.0-30-rt-amd64"),
    )
    kernel = apt_state._kernel(owners, packages)
    assert kernel["running_package_installed"] is False
    assert kernel["newest_installed"]["release"] == "6.1.0-28-amd64"


def test_kernel_release_candidate_has_its_final_releases_flavour(monkeypatch):
    """A release candidate is its flavour's kernel like the final release:
    running 6.7-rc7-amd64, the installed 6.7.1-amd64 is newer, and so is a
    later rc; another flavour's is not."""
    monkeypatch.setattr(apt_state, "_running_release", lambda: "6.7-rc7-amd64")
    owners, packages = _kernel_rows(
        ("linux-image-6.7-rc7-amd64", "6.7~rc7-1~exp1", "6.7-rc7-amd64"),
        ("linux-image-6.7.1-amd64", "6.7.1-1~exp1", "6.7.1-amd64"),
        ("linux-image-6.8-rc1-rt-amd64", "6.8~rc1-1~exp1", "6.8-rc1-rt-amd64"),
    )
    kernel = apt_state._kernel(owners, packages)
    assert kernel["newest_installed"]["release"] == "6.7.1-amd64"


# --- consistency --------------------------------------------------------------


def test_locked(root, monkeypatch):
    lock = put(root, "/var/lib/dpkg/lock")
    st = os.stat(lock)
    dev = "%02x:%02x:%d" % (os.major(st.st_dev), os.minor(st.st_dev), st.st_ino)
    assert not apt_state.locked(["/var/lib/dpkg/missing"])
    # /proc/locks unreadable: not locked.
    assert not apt_state.locked(["/var/lib/dpkg/lock"])
    put(
        root,
        "/proc/locks",
        "1: POSIX  ADVISORY  WRITE 1 zz:zz:1 0 EOF\n2: FLOCK ADVISORY WRITE 2 00:01:5 0 EOF\n",
    )
    assert not apt_state.locked(["/var/lib/dpkg/lock"])
    put(root, "/proc/locks", f"1: POSIX  ADVISORY  WRITE 812 {dev} 0 EOF\n")
    assert apt_state.locked(["/var/lib/dpkg/lock"])


# Value: protects=/proc/locks device numbers read as hex (fd:1a = 253:26,
# an LVM root); fails_when=major/minor are parsed in decimal, so a held dpkg
# lock on device-mapper goes unseen; why_new=test_locked uses the test
# host's own st_dev, decimal-identical on an 08:01 disk; seam=none;
# no_claim=which lock files are watched.
def test_locked_reads_hex_device_numbers(root, monkeypatch):
    monkeypatch.setattr(apt_state, "_lock_ids", lambda paths: {(0xFD, 0x1A, 1234)})
    put(root, "/proc/locks", "1: POSIX  ADVISORY  WRITE 812 253:26:1234 0 EOF\n")
    assert not apt_state.locked(["/var/lib/dpkg/lock"])
    put(root, "/proc/locks", "1: POSIX  ADVISORY  WRITE 812 fd:1a:1234 0 EOF\n")
    assert apt_state.locked(["/var/lib/dpkg/lock"])


def test_dpkg_interrupted(root):
    assert not apt_state.dpkg_interrupted("/var/lib/dpkg")
    put(root, "/var/lib/dpkg/updates/tmp.i")
    assert not apt_state.dpkg_interrupted("/var/lib/dpkg")
    put(root, "/var/lib/dpkg/updates/0003")
    assert apt_state.dpkg_interrupted("/var/lib/dpkg")


def test_snapshot(root, monkeypatch):
    assert apt_state._snapshot("/lists/", "/status") == (None, ())
    put(root, "/status", mtime=100)
    put(root, "/lists/a_InRelease", b"12", mtime=200)
    put(root, "/lists/b_Release", b"1", mtime=300)
    put(root, "/lists/b_Release.gpg", mtime=300)
    put(root, "/lists/a_main_Packages", mtime=300)
    assert apt_state._snapshot("/lists/", "/status") == (
        100 * 10**9,
        (("a_InRelease", 200 * 10**9, 2), ("b_Release", 300 * 10**9, 1)),
    )
    real_stat = apt_state._stat
    monkeypatch.setattr(
        apt_state, "_stat", lambda p: None if p.endswith("_Release") else real_stat(p)
    )
    assert apt_state._snapshot("/lists/", "/status")[1] == (
        ("a_InRelease", 200 * 10**9, 2),
    )


# --- the read -----------------------------------------------------------------

LISTS = "/var/lib/apt/lists/"
DEB = "https://deb.debian.org/debian/"
DEB_BASE = DEB + "dists/bookworm/"
DEB_PREFIX = LISTS + "deb.debian.org_debian_dists_bookworm_"


def dpkg_answers(extra=None):
    answers = {
        DPKG: (0, "installed\thold\tfoo\tfoo\tamd64\t1.0\n", ""),
        KERNELS: (1, "", ""),
        SIMULATE: (0, "", ""),
        POLICY + " foo": (0, "", ""),
    }
    answers.update(extra or {})
    return answers


SOURCE_DIRS = dict(
    DIRS, SOURCELIST="/etc/apt/sources.list", SOURCEPARTS="/etc/apt/sources.list.d/"
)


def read(root, rel, norel, err="", extra=None):
    answers = dpkg_answers(extra)
    answers[REL] = (0, rel, "")
    answers[NOREL] = (0, norel, err)
    return apt_state._read_once(FakeReader(answers), SOURCE_DIRS)


def test_read_once_failures(root):
    with pytest.raises(apt_state.AptStateError) as e:
        apt_state._read_once(FakeReader({REL: (100, "", "")}), DIRS)
    assert e.value.reason == "apt_failed"
    with pytest.raises(apt_state.AptStateError):
        apt_state._read_once(
            FakeReader({REL: (0, "", ""), NOREL: (100, "", "")}), LISTS
        )


def test_read_once_suite_and_missing_targets(root, monkeypatch):
    monkeypatch.setattr(apt_state, "_running_release", lambda: "x")
    put(root, DEB_PREFIX + "InRelease", SIGNED, mtime=1000)
    amd64 = target(
        DEB_BASE,
        "main/binary-amd64/Packages",
        DEB,
        DEB_PREFIX + "main_binary-amd64_Packages",
    )
    contrib = target(
        DEB_BASE,
        "contrib/binary-amd64/Packages",
        DEB,
        DEB_PREFIX + "contrib_binary-amd64_Packages",
        Component="contrib",
    )
    i386 = target(
        DEB_BASE,
        "main/binary-i386/Packages",
        DEB,
        DEB_PREFIX + "main_binary-i386_Packages",
        Architecture="i386",
    )
    incomplete = "MetaKey: x\n"
    norel = "\n".join([amd64, contrib, i386, incomplete])
    err = (
        "W: Unable to read /etc/apt/sources.list.d/a.list - open (13: Permission denied)\n"
        "W: other\n"
        "W: Unable to read /etc/apt/sources.list.d/a.list - open (13: Permission denied)\n"
        # A private proxy config warns the same way: not a sources file.
        "W: Unable to read /etc/apt/apt.conf.d/90proxy - open (13: Permission denied)\n"
    )
    state = read(root, "", norel, err)
    assert state.unreadable_sources == 1
    assert [s["key"] for s in state.suites] == [
        sha("deb.debian.org/debian/dists/bookworm")
    ]
    suite = state.suites[0]
    assert suite["components"] == ["contrib", "main"]
    assert suite["origin"] == "Debian"
    assert suite["date"] == "2026-07-11T10:16:37Z"
    assert suite["release_file"] == "InRelease"
    assert suite["check"] is None
    assert "_check" not in suite
    # i386 is not in Architectures, contrib is empty: only main/amd64 is missing.
    assert [
        (m["component"], m["architecture"]) for m in state.targets_without_index
    ] == [("main", "amd64")]
    assert state.check_targets == [
        {
            "key": suite["key"],
            "scheme": "https",
            "url": DEB_BASE + "InRelease",
            "detail": None,
            "mtime": 1000.0,
        }
    ]
    assert state.held == [{"name": "foo", "arch": "amd64", "version": "1.0"}]
    assert state.kernel["running_package"] is None
    # Indexed: no longer missing.
    rel = "Base-URI: %s\nMetaKey: main/binary-amd64/Packages\n" % DEB_BASE
    assert read(root, rel, amd64).targets_without_index == []


def test_read_once_maps_policy_sources_to_repository_keys(root, monkeypatch):
    monkeypatch.setattr(apt_state, "_running_release", lambda: "x")
    description = "https://deb.debian.org/debian bookworm/main amd64 Packages"
    amd64 = target(
        DEB_BASE,
        "main/binary-amd64/Packages",
        DEB,
        DEB_PREFIX + "main_binary-amd64_Packages",
        Description=description,
    )
    policy = (
        "foo:\n  Installed: 1.0\n  Candidate: 1.0\n  Version table:\n\n"
        " *** 1.0 500\n        500 %s\n        100 /var/lib/dpkg/status\n" % description
    )
    state = read(root, "", amd64, extra={POLICY + " foo": (0, policy, "")})
    key = sha("deb.debian.org/debian/dists/bookworm")
    assert state.policy["rows"][0]["versions"] == [
        {"version": "1.0", "priority": 500, "phased": None, "keys": [key]}
    ]
    assert state.upgrade == {
        "install": [],
        "kept_back": [],
        "phasing": [],
        "truncated": {"install": False, "kept_back": False, "phasing": False},
    }


def test_read_once_sends_a_flat_repository_s_folder_as_a_mark(root):
    base = "https://packages.example.test/team/el9/"
    prefix = LISTS + "packages.example.test_team_el9_"
    norel = target(
        base,
        "Packages",
        "https://packages.example.test/",
        prefix + "Packages",
        Release="team/el9/",
        Component=None,
    )
    state = read(root, "", norel)
    assert [m["dist"] for m in state.targets_without_index] == ["(a6130c7f)"]
    put(root, prefix + "InRelease", SIGNED)
    assert [s["dist"] for s in read(root, "", norel).suites] == ["(a6130c7f)"]


def test_read_once_folds_the_targets_whose_components_are_not_sent(root):
    # A row says a component or null. Two of them left out say the same thing of
    # one repository, and the server is told once.
    base = "https://packages.example.test/apt/dists/stable/"
    repo = "https://packages.example.test/apt/"
    prefix = LISTS + "packages.example.test_apt_dists_stable_"
    norel = "\n".join(
        target(
            base,
            component + "/binary-amd64/Packages",
            repo,
            prefix + component.replace("/", "_") + "_binary-amd64_Packages",
            Release="stable",
            Component=component,
        )
        for component in ["team/a", "team/b", "main"]
    )
    rows = read(root, "", norel).targets_without_index
    assert [(m["dist"], m["component"]) for m in rows] == [
        ("stable", None),
        ("stable", "main"),
    ]


def test_read_once_never_fetched_suite_lists_every_target(root, monkeypatch):
    monkeypatch.setattr(apt_state, "_running_release", lambda: "x")
    repo = "https://enterprise.proxmox.com/debian/pve/"
    base = repo + "dists/bookworm/"
    prefix = LISTS + "enterprise.proxmox.com_debian_pve_dists_bookworm_"
    norel = "\n".join(
        [
            target(
                base,
                "pve-enterprise/binary-amd64/Packages",
                repo,
                prefix + "pve-enterprise_binary-amd64_Packages",
                Component="pve-enterprise",
            ),
            target(
                base,
                "pve-enterprise/i18n/Translation-en",
                repo,
                prefix + "pve-enterprise_i18n_Translation-en",
                Component="pve-enterprise",
                Identifier="Translations",
                Architecture=None,
                Language="en",
            ),
        ]
    )
    state = read(root, "", norel)
    assert state.suites == []
    assert [m["identifier"] for m in state.targets_without_index] == [
        "Packages",
        "Translations",
    ]
    assert state.targets_without_index[1]["architecture"] is None
    assert state.targets_without_index[1]["language"] == "en"


def test_read_once_skips_odd_uris_and_unlocatable_release(root, monkeypatch):
    monkeypatch.setattr(apt_state, "_running_release", lambda: "x")
    odd = target(
        "https://b/x/dists/s/", "m/binary-amd64/Packages", "https://a/x/", LISTS + "a"
    )
    unlocatable = target(
        DEB_BASE, "main/binary-amd64/Packages", DEB, LISTS + "elsewhere"
    )
    state = read(root, "", odd + "\n" + unlocatable)
    assert state.suites == []
    assert len(state.targets_without_index) == 1


def test_read_once_release_unreadable_or_too_big(root, monkeypatch):
    monkeypatch.setattr(apt_state, "_running_release", lambda: "x")
    put(root, DEB_PREFIX + "InRelease", SIGNED, mtime=1000)
    amd64 = target(
        DEB_BASE,
        "main/binary-i386/Packages",
        DEB,
        DEB_PREFIX + "main_binary-i386_Packages",
        Architecture="i386",
    )
    # Too big to read the lists: header fields lost too, every target counted.
    monkeypatch.setattr(apt_state, "RELEASE_FILE_MAX_BYTES", 10)
    state = read(root, "", amd64)
    assert len(state.targets_without_index) == 1
    monkeypatch.setattr(apt_state, "RELEASE_FILE_MAX_BYTES", 16 * 1024 * 1024)
    monkeypatch.setattr(apt_state, "_read_file", lambda path, limit: None)
    state = read(root, "", amd64)
    assert state.suites[0]["origin"] is None
    assert len(state.targets_without_index) == 1


# Value: protects=a suite with an unindexed target has its whole release
# file read, so a checksum entry past the header bytes still decides the
# target (Ubuntu's InRelease is ~250 KB); fails_when=the read is capped at
# RELEASE_HEADER_BYTES and the listed-but-unfetched target is hidden;
# why_new=the existing release tests fit in the header read; seam=none;
# no_claim=the header-only read of a fully indexed suite.
def test_read_once_reads_the_listing_past_the_header(root, monkeypatch):
    monkeypatch.setattr(apt_state, "_running_release", lambda: "x")
    monkeypatch.setattr(apt_state, "RELEASE_HEADER_BYTES", 128)
    padding = "".join(f" {i:04x} 1 pad/binary-amd64/Packages{i}\n" for i in range(50))
    release = (
        "Origin: X\nArchitectures: amd64\nSHA256:\n"
        + padding
        + " aaaa 7 main/binary-amd64/Packages\n"
        + " bbbb 0 contrib/binary-amd64/Packages\n"
    )
    assert release.index("main/binary-amd64") > apt_state.RELEASE_HEADER_BYTES
    put(root, DEB_PREFIX + "Release", release)
    norel = "\n".join(
        target(
            DEB_BASE,
            f"{comp}/binary-amd64/Packages",
            DEB,
            f"{DEB_PREFIX}{comp}_binary-amd64_Packages",
            **c,
        )
        for comp, c in (("main", {}), ("contrib", {"Component": "contrib"}))
    )
    state = read(root, "", norel)
    assert state.suites[0]["origin"] == "X"
    assert [m["component"] for m in state.targets_without_index] == ["main"]


def test_read_once_merges_http_and_https(root, monkeypatch):
    monkeypatch.setattr(apt_state, "_running_release", lambda: "x")
    put(root, DEB_PREFIX + "InRelease", SIGNED, mtime=1000)
    http = "http://deb.debian.org/debian/"
    rel = "".join(
        f"Base-URI: {b}dists/bookworm/\nMetaKey: {m}\n\n"
        for b in (http, DEB)
        for m in ("main/binary-amd64/Packages", "contrib/binary-amd64/Packages")
    )
    records = [
        target(
            http + "dists/bookworm/",
            "main/binary-amd64/Packages",
            http,
            DEB_PREFIX + "main_binary-amd64_Packages",
        ),
        target(
            DEB_BASE,
            "contrib/binary-amd64/Packages",
            DEB,
            DEB_PREFIX + "contrib_binary-amd64_Packages",
            Component="contrib",
        ),
    ]
    state = read(root, rel, "\n".join(records))
    assert len(state.suites) == 1
    assert state.suites[0]["scheme"] == "https"
    assert state.suites[0]["components"] == ["contrib", "main"]
    assert state.check_targets[0]["url"].startswith("https://")
    # https read first, then another scheme for the same key: https is kept.
    tor = "tor+http://deb.debian.org/debian/"
    records.append(
        target(
            tor + "dists/bookworm/",
            "main/binary-amd64/Packages",
            tor,
            DEB_PREFIX + "main_binary-amd64_Packages",
        )
    )
    state = read(root, rel, "\n".join(records))
    assert state.suites[0]["scheme"] == "https"
    assert state.check_targets[0]["url"].startswith("https://")


def test_the_rows_of_an_address_it_cannot_read(root):
    """A scheme and a component that are not of the forms we know leave neither in the
    suite's row nor in the row of a target without its index."""
    repo = "team+x://repo.example.net/debian/"
    prefix = f"{LISTS}repo.example.net_debian_dists_bookworm_"
    odd = target(
        repo + "dists/bookworm/",
        "main/binary-amd64/Packages",
        repo,
        f"{prefix}main_binary-amd64_Packages",
        Component="https://team@repo/debian",
    )
    missing = read(root, "", odd).targets_without_index
    assert [(m["scheme"], m["component"]) for m in missing] == [(None, None)]
    put(root, prefix + "Release", "Origin: X\n")
    suite = read(root, "", odd).suites[0]
    assert (suite["host"], suite["scheme"]) == ("repo.example.net", None)
    assert suite["components"] == []


def test_read_once_caps(root, monkeypatch):
    monkeypatch.setattr(apt_state, "_running_release", lambda: "x")
    monkeypatch.setattr(apt_state, "MAX_SUITES", 1)
    monkeypatch.setattr(apt_state, "MAX_TARGETS_WITHOUT_INDEX", 1)
    monkeypatch.setattr(apt_state, "MAX_COMPONENTS", 1)
    records = []
    for dist in ("a", "b"):
        base = f"{DEB}dists/{dist}/"
        prefix = f"{LISTS}deb.debian.org_debian_dists_{dist}_"
        put(
            root,
            prefix + "Release",
            "Origin: X\nSHA256:\n a 1 main/binary-amd64/Packages\n b 1 contrib/binary-amd64/Packages\n",
        )
        for comp in ("main", "contrib"):
            records.append(
                target(
                    base,
                    f"{comp}/binary-amd64/Packages",
                    DEB,
                    f"{prefix}{comp}_binary-amd64_Packages",
                    Component=comp,
                )
            )
    state = read(root, "", "\n".join(records))
    assert len(state.suites) == 1 and state.suites_truncated
    assert state.suites[0]["components"] == ["contrib"]
    assert state.components_truncated
    assert len(state.check_targets) == 1
    assert len(state.targets_without_index) == 1 and state.targets_truncated


def test_consistent_read_dpkg_interrupted(root):
    put(root, "/var/lib/dpkg/updates/0001")
    with pytest.raises(apt_state.AptStateError) as e:
        apt_state._consistent_read(None, DIRS, lambda s: False)
    assert e.value.reason == "dpkg_interrupted"


def consistent(monkeypatch, locks, snapshots, sleep_result=False):
    lock_answers = iter(locks)
    snap_answers = iter(snapshots)
    monkeypatch.setattr(apt_state, "locked", lambda paths: next(lock_answers))
    monkeypatch.setattr(
        apt_state, "_snapshot", lambda lists, status: next(snap_answers)
    )
    monkeypatch.setattr(apt_state, "_read_once", lambda reader, dirs: "state")
    sleeps = []

    def sleep(seconds):
        sleeps.append(seconds)
        return sleep_result

    try:
        return (
            apt_state._consistent_read(None, DIRS, sleep),
            sleeps,
        )
    except apt_state.AptStateError as e:
        return e.reason, sleeps


def test_consistent_read_ok(root, monkeypatch):
    assert consistent(monkeypatch, [False, False], [1, 1]) == ("state", [])


def test_consistent_read_waits_once_for_a_lock(root, monkeypatch):
    assert consistent(monkeypatch, [True, False, False], [1, 1]) == ("state", [30])
    assert consistent(monkeypatch, [True, True], []) == ("locked", [30])
    assert consistent(monkeypatch, [True], [], sleep_result=True) == ("locked", [30])


def test_consistent_read_retries_once_when_apt_moves(root, monkeypatch):
    assert consistent(monkeypatch, [False, False, False], [1, 2, 2, 2]) == ("state", [])
    assert consistent(monkeypatch, [False, False], [1, 2, 2, 3]) == ("busy", [])


def test_consistent_read_lock_taken_during_the_read(root, monkeypatch):
    assert consistent(monkeypatch, [False, True, False, True], [1, 1, 1, 1]) == (
        "locked",
        [30],
    )


# --- host facts ---------------------------------------------------------------


def test_periodic(root):
    ids = {}
    assert apt_state._periodic({}, 1000, ids) == {
        "update_package_lists": None,
        "enabled": False,
        "interval_s": 0,
        "update_stamp_age_s": None,
        "timer_last_trigger_age_s": None,
    }
    assert ids == {"update_stamp": None, "timer_stamp": None}
    put(root, apt_state.UPDATE_STAMP, mtime=400)
    put(root, apt_state.TIMER_STAMP, mtime=900)
    ids = {}
    assert apt_state._periodic(
        {"apt::periodic::update-package-lists": "1"}, 1000, ids
    ) == {
        "update_package_lists": "1",
        "enabled": True,
        "interval_s": 86400,
        "update_stamp_age_s": 600,
        "timer_last_trigger_age_s": 100,
    }
    assert ids == {"update_stamp": 400 * 10**9, "timer_stamp": 900 * 10**9}


def test_reboot_pkgs(root, monkeypatch):
    assert apt_state._reboot_pkgs() == ([], False)
    put(root, apt_state.REBOOT_REQUIRED_PKGS, "a\n\nb\na\n")
    assert apt_state._reboot_pkgs() == (["a", "b"], False)
    monkeypatch.setattr(apt_state, "MAX_REBOOT_PKGS", 1)
    assert apt_state._reboot_pkgs() == (["a"], True)


def test_container(root):
    assert apt_state._container() is None
    put(root, apt_state.PODMAN_MARK)
    assert apt_state._container() == "podman"
    put(root, apt_state.DOCKER_MARK)
    assert apt_state._container() == "docker"
    put(root, apt_state.CONTAINER_MARK, "NOT valid!\n")
    assert apt_state._container() == "docker"
    put(root, apt_state.CONTAINER_MARK, "lxc\n")
    assert apt_state._container() == "lxc"


def test_livepatch(root):
    assert apt_state._livepatch_patches() is None
    os.makedirs(os.path.join(str(root), "sys/kernel/livepatch"))
    assert apt_state._livepatch_patches() == 0
    os.makedirs(os.path.join(str(root), "sys/kernel/livepatch/lp1"))
    assert apt_state._livepatch_patches() == 1


def test_reboot(root):
    ids = {}
    kernel = {"running": "x"}
    assert apt_state._reboot(kernel, 1000, ids) == (
        {
            "required": False,
            "required_age_s": None,
            "pkgs": [],
            "livepatch_patches": None,
            "kernel": {"running": "x", "container": None},
        },
        False,
    )
    assert ids == {"reboot_required": None}
    assert kernel == {"running": "x"}
    put(root, apt_state.REBOOT_REQUIRED, mtime=100)
    reboot, _ = apt_state._reboot(kernel, 1000, ids)
    assert reboot["required"] is True
    assert reboot["required_age_s"] == 900
    assert ids == {"reboot_required": 100 * 10**9}


def test_timezone(root):
    assert apt_state._timezone() is None
    put(root, apt_state.TIMEZONE_FILE, "")
    assert apt_state._timezone() is None
    put(root, apt_state.TIMEZONE_FILE, "Europe/Berlin\n")
    assert apt_state._timezone() == "Europe/Berlin"
    link = os.path.join(str(root), "etc/localtime")
    os.symlink("/usr/share/zoneinfo/posix/America/New_York", link)
    assert apt_state._timezone() == "America/New_York"
    os.remove(link)
    os.symlink("/usr/share/zoneinfo/../../etc/passwd", link)
    assert apt_state._timezone() == "Europe/Berlin"
    put(root, apt_state.TIMEZONE_FILE, "bad zone\n")
    assert apt_state._timezone() is None
    # A trailing newline is not part of a zone name ($ alone would accept it).
    os.remove(link)
    os.symlink("/usr/share/zoneinfo/Europe/Paris\n", link)
    assert apt_state._timezone() is None


JOURNAL = (
    "journalctl --unit pve-daily-update.service --since -48h --output json "
    "--lines 500 --no-pager"
)


def journal_line(stamp, message, unit="pve-daily-update.service"):
    entry = {"__REALTIME_TIMESTAMP": stamp, "MESSAGE": message}
    if unit is not None:
        entry["_SYSTEMD_UNIT"] = unit
    return json.dumps(entry)


def test_journal_errors_absent_off_pve(root):
    assert apt_state._journal_errors(None, True, 0, {}) == (apt_state._ABSENT, False)


def test_journal_errors_unreadable(root, monkeypatch):
    put(root, apt_state.PVE_UPDATE_BIN)
    assert apt_state._journal_errors(None, False, 0, {}) == (None, False)
    monkeypatch.setattr(apt_state.journal_policy, "unit_allowed", lambda unit: False)
    assert apt_state._journal_errors(None, True, 0, {}) == (None, False)
    monkeypatch.setattr(apt_state.journal_policy, "unit_allowed", lambda unit: True)
    for answer in (
        apt_state.AptStateError("timeout"),
        (1, "", "Failed"),
        (0, "", "Hint: You are currently not seeing messages from other users"),
        (0, "", "No journal files were opened due to insufficient permissions."),
    ):
        reader = FakeReader({JOURNAL: answer})
        assert apt_state._journal_errors(reader, True, 0, {}) == (None, False)


def test_journal_errors_lines(root, monkeypatch):
    put(root, apt_state.PVE_UPDATE_BIN)
    lines = [
        journal_line("3000000", "update apt database failed: exit code 100"),
        journal_line("1000000", list(b"update apt database failed: x"), unit=None),
        journal_line("2000000", "other message"),
        journal_line("bad", "update apt database failed"),
        journal_line("4000000", [999]),
        journal_line("5000000", "update apt database failed", unit=5),
        "not json",
        "[1]",
    ]
    ids = {}
    rows, truncated = apt_state._journal_errors(
        FakeReader({JOURNAL: (0, "\n".join(lines), "")}), True, 10, ids
    )
    assert rows == [
        {"age_s": 5, "unit": "pve-daily-update.service"},
        {"age_s": 7, "unit": "pve-daily-update.service"},
        {"age_s": 9, "unit": "pve-daily-update.service"},
    ]
    assert truncated is False
    assert ids == {"journal": [5000000, 3000000, 1000000]}
    monkeypatch.setattr(apt_state, "MAX_JOURNAL_ERRORS", 1)
    rows, truncated = apt_state._journal_errors(
        FakeReader({JOURNAL: (0, "\n".join(lines), "")}), True, 10, ids
    )
    assert len(rows) == 1 and truncated
    assert ids == {"journal": [5000000]}


# --- repository checks --------------------------------------------------------


def test_check_result_has_every_key():
    assert apt_state._check_result("skipped", "file") == {
        "outcome": "skipped",
        "scheme": "file",
        "status": None,
        "remote_date": None,
        "reason": None,
        "detail": None,
    }
    assert apt_state._check_result("skipped", "team")["scheme"] is None


@pytest.mark.parametrize(
    "settings,scheme,host,expected",
    [
        ({}, "http", "h", (None, None)),
        (
            {"acquire::http::proxy": "http://p:3128/"},
            "http",
            "h",
            ("http://p:3128/", None),
        ),
        (
            {"acquire::http::proxy": "http://p:3128/"},
            "https",
            "h",
            ("http://p:3128/", None),
        ),
        (
            {
                "acquire::http::proxy": "http://p:1/",
                "acquire::https::proxy": "http://q:2/",
            },
            "https",
            "h",
            ("http://q:2/", None),
        ),
        (
            {
                "acquire::https::proxy": "http://q:2/",
                "acquire::http::proxy::h": "http://s:3/",
            },
            "https",
            "H",
            ("http://s:3/", None),
        ),
        (
            {
                "acquire::http::proxy": "http://p:1/",
                "acquire::http::proxy::h": "DIRECT",
            },
            "http",
            "h",
            (None, None),
        ),
        ({"acquire::http::proxy": "direct"}, "http", "h", (None, None)),
        (
            {"acquire::http::proxy-auto-detect": "/usr/bin/auto"},
            "http",
            "h",
            (None, "proxy_auto_detect"),
        ),
        (
            {"acquire::http::proxyautodetect": "true"},
            "https",
            "h",
            (None, "proxy_auto_detect"),
        ),
        (
            {"acquire::http::proxy": "socks5h://p:1"},
            "http",
            "h",
            (None, "proxy_scheme"),
        ),
        ({"acquire::http::proxy": "proxy:3128"}, "http", "h", (None, "proxy_scheme")),
        (
            {"acquire::http::proxy": "http://p:99999"},
            "http",
            "h",
            (None, "proxy_scheme"),
        ),
        (
            {"acquire::http::proxy": "http://u:pw@p:1/"},
            "http",
            "h",
            (None, "proxy_credentials"),
        ),
        ({"acquire::http::proxy": "http://p:1/"}, "http", None, ("http://p:1/", None)),
    ],
)
def test_proxy_for(settings, scheme, host, expected):
    assert apt_state._proxy_for(settings, scheme, host) == expected


def test_ca_bundle(root):
    import certifi

    assert apt_state._ca_bundle({}) == certifi.where()
    system = put(root, apt_state.SYSTEM_CA_BUNDLE)
    assert apt_state._ca_bundle({}) == system
    custom = put(root, "/etc/ssl/custom.pem")
    assert (
        apt_state._ca_bundle({"acquire::https::cainfo": "/etc/ssl/custom.pem"})
        == custom
    )
    assert apt_state._ca_bundle({"acquire::https::cainfo": "/missing.pem"}) == system


class FakeResponse:
    def __init__(self, status=200, chunks=(), headers=None, error=None):
        self.status_code = status
        self.chunks = chunks
        self.headers = headers or {}
        self.error = error
        self.closed = False

    def iter_content(self, chunk_size):
        for chunk in self.chunks:
            yield chunk
        if self.error is not None:
            raise self.error

    def close(self):
        self.closed = True


class FakeSession:
    instances: list = []

    def __init__(self, answer):
        self.answer = answer
        self.trust_env = True
        self.closed = False
        self.kwargs = None
        FakeSession.instances.append(self)

    def get(self, url, **kwargs):
        self.kwargs = kwargs
        if isinstance(self.answer, Exception):
            raise self.answer
        return self.answer

    def close(self):
        self.closed = True


def fetch_with(monkeypatch, answer, timeout=5):
    FakeSession.instances = []
    monkeypatch.setattr(requests, "Session", lambda: FakeSession(answer))
    return apt_state._fetch(
        "https://h/InRelease", {"A": "b"}, "http://p:1/", timeout, "/ca"
    )


def test_fetch_reads_a_bounded_prefix(monkeypatch):
    monkeypatch.setattr(apt_state, "CHECK_READ_BYTES", 10)
    response = FakeResponse(
        200, [b"12345", b"", b"67890", b"abc", b"never"], {"X-A": "1"}
    )
    assert fetch_with(monkeypatch, response) == (
        200,
        {"x-a": "1"},
        b"1234567890",
        False,
    )
    session = FakeSession.instances[0]
    assert session.trust_env is False
    assert session.closed and response.closed
    assert session.kwargs == {
        "headers": {"A": "b"},
        "proxies": {"http": "http://p:1/", "https": "http://p:1/"},
        "timeout": (5, 5),
        "stream": True,
        "allow_redirects": False,
        "verify": "/ca",
    }


def test_fetch_without_proxy_and_without_body(monkeypatch):
    FakeSession.instances = []
    response = FakeResponse(304, [b"ignored"])
    monkeypatch.setattr(requests, "Session", lambda: FakeSession(response))
    assert apt_state._fetch("https://h/x", {}, None, 5, True) == (304, {}, b"", True)
    assert FakeSession.instances[0].kwargs["proxies"] == {}


def test_fetch_can_ask_for_the_head_alone(monkeypatch):
    FakeSession.instances = []
    response = FakeResponse(200, [], {"Last-Modified": "x"})
    monkeypatch.setattr(requests, "Session", lambda: FakeSession(response))
    monkeypatch.setattr(FakeSession, "head", FakeSession.get, raising=False)
    monkeypatch.setattr(FakeSession, "get", None)
    asked = apt_state._bounded_fetch("https://h/x", {}, None, 5, True, method="HEAD")
    assert asked == (200, {"last-modified": "x"}, b"", True)
    assert FakeSession.instances[0].kwargs["allow_redirects"] is False


def test_fetch_stops_reading_at_its_deadline(monkeypatch):
    response = FakeResponse(200, [b"a", b"b"])
    assert fetch_with(monkeypatch, response, timeout=-1) == (200, {}, b"a", False)


@pytest.mark.parametrize(
    "chunks,body,whole",
    [
        # Read to its end, under the cap.
        ([b"12345", b"67"], b"1234567", True),
        # A read that reaches the cap stops there, nothing past it read (the
        # response raises if it is): cut, even at its exact size, whatever
        # its headers say.
        ([b"12345", b"67890"], b"1234567890", False),
        ([b"1234567890ab"], b"1234567890", False),
    ],
)
def test_fetch_says_whether_it_read_the_whole_body(monkeypatch, chunks, body, whole):
    monkeypatch.setattr(apt_state, "CHECK_READ_BYTES", 10)
    # A body that reaches the cap must not be read on: the response raises.
    past = AssertionError("read past the cap")
    reaches = sum(map(len, chunks)) >= 10
    response = FakeResponse(
        200, chunks, {"Content-Length": "10"}, error=past if reaches else None
    )
    assert fetch_with(monkeypatch, response)[2:] == (body, whole)


@pytest.mark.parametrize(
    "error,reason",
    [
        (requests.exceptions.ProxyError("p"), "proxy"),
        (requests.exceptions.SSLError("s"), "tls"),
        (requests.exceptions.ConnectTimeout("t"), "timeout"),
        (requests.exceptions.ReadTimeout("t"), "timeout"),
        (
            requests.exceptions.ConnectionError(
                mock.Mock(reason=NameResolutionError("h", None, "nope"))
            ),
            "dns",
        ),
        (
            requests.exceptions.ConnectionError(mock.Mock(reason=OSError("x"))),
            "connect",
        ),
        (requests.exceptions.ConnectionError(), "connect"),
        (requests.exceptions.InvalidURL("u"), "protocol"),
    ],
)
def test_fetch_classifies_failures(monkeypatch, error, reason):
    with pytest.raises(apt_state.CheckFailure) as e:
        fetch_with(monkeypatch, error)
    assert e.value.reason == reason
    assert FakeSession.instances[0].closed


@pytest.mark.parametrize(
    "error,reason",
    [
        (requests.exceptions.ReadTimeout("t"), "timeout"),
        (requests.exceptions.ChunkedEncodingError("c"), "protocol"),
    ],
)
def test_fetch_classifies_body_failures(monkeypatch, error, reason):
    response = FakeResponse(200, [b"a"], error=error)
    with pytest.raises(apt_state.CheckFailure) as e:
        fetch_with(monkeypatch, response)
    assert e.value.reason == reason
    assert response.closed


NOW = 1796162400.0
URL = "https://deb.debian.org/debian/dists/bookworm/InRelease"


def answering(monkeypatch, answers):
    calls = []

    def fetch(url, headers, proxy, timeout, verify):
        calls.append((url, headers, proxy))
        answer = answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        # (status, headers, body) reads as a body the fetch read whole.
        return answer if len(answer) == 4 else (*answer, True)

    monkeypatch.setattr(apt_state, "_fetch", fetch)
    monkeypatch.setattr(apt_state, "_ca_bundle", lambda settings: "/ca")
    return calls


def test_check_suite_not_modified(monkeypatch):
    calls = answering(monkeypatch, [(304, {}, b"")])
    result = apt_state.check_suite(URL, 1000, {}, NOW)
    assert result == apt_state._check_result("not_modified", "https", status=304)
    url, headers, proxy = calls[0]
    assert headers["If-Modified-Since"] == formatdate(1000, usegmt=True)
    assert headers["User-Agent"].startswith("fivenines-agent/")
    assert proxy is None


def test_check_suite_modified_and_rejected(monkeypatch):
    body = b"-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\nDate: Tue, 01 Dec 2026 21:10:31 UTC\n"
    answering(monkeypatch, [(200, {}, body)])
    assert apt_state.check_suite(URL, 1000, {}, NOW) == apt_state._check_result(
        "modified", "https", status=200, remote_date="2026-12-01T21:10:31Z"
    )
    answering(monkeypatch, [(200, {}, b"Origin: X\n")])
    assert apt_state.check_suite(URL, 1000, {}, NOW)["reason"] == "no_date"
    future = b"Date: Tue, 01 Dec 2026 23:00:01 UTC\n"
    answering(monkeypatch, [(200, {}, future)])
    assert apt_state.check_suite(URL, 1000, {}, NOW) == apt_state._check_result(
        "rejected", "https", status=200, reason="future_date"
    )
    within = b"Date: Tue, 01 Dec 2026 22:59:59 UTC\n"
    answering(monkeypatch, [(200, {}, within)])
    assert apt_state.check_suite(URL, 1000, {}, NOW)["outcome"] == "modified"


class SlowHead(FakeResponse):
    """A release file whose head arrives slowly: each chunk after the first
    comes `pause` seconds (on the fake clock) after the one before it."""

    def __init__(self, chunks, pause, clock):
        super().__init__(200, chunks)
        self.pause = pause
        self.clock = clock

    def iter_content(self, chunk_size):
        for i, chunk in enumerate(self.chunks):
            if i:
                self.clock[0] += self.pause
            yield chunk


@pytest.mark.parametrize(
    "head,cut,run_left,outcome,reason",
    [
        # The check's own 10 s ran out inside the Date line (#407): the date it
        # holds is another one (10:42:17 read as 10:04:00).
        (
            b"Origin: Debian\n",
            b"Date: Fri, 18 Dec 2026 10:4",
            None,
            "rejected",
            "truncated",
        ),
        (
            b"Origin: Debian\n",
            b"Date: Fri, 18 Dec 2026 10:42:1",
            None,
            "rejected",
            "truncated",
        ),
        (
            b"Origin: Debian\n",
            b"Date: Fri, 18 Dec 2026 10:42:17 +01",
            None,
            "rejected",
            "truncated",
        ),
        # No whole line at all: nothing is read.
        (b"", b"Date: Fri, 18 Dec 2026 10:4", None, "rejected", "truncated"),
        # The run's remainder cut it: the run's time, not the repository's.
        (b"Origin: Debian\n", b"Date: Fri, 18 Dec 2026 10:4", 5, "skipped", "budget"),
        # A run deadline later than the check's own: the repository's.
        (
            b"Origin: Debian\n",
            b"Date: Fri, 18 Dec 2026 10:4",
            30,
            "rejected",
            "truncated",
        ),
        # A whole Date line that does not parse is no Date, cut or not.
        (b"Origin: Debian\n", b"Date: bad\nLabel: De", None, "rejected", "no_date"),
    ],
)
def test_check_suite_never_reads_a_date_its_deadline_cut(
    monkeypatch, head, cut, run_left, outcome, reason
):
    clock = [1000.0]
    monkeypatch.setattr(apt_state.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(apt_state, "_ca_bundle", lambda settings: "/ca")
    response = SlowHead([head, cut, b"2:17 UTC\nLabel: x\n"], 11, clock)
    monkeypatch.setattr(requests, "Session", lambda: FakeSession(response))
    run_deadline = None if run_left is None else clock[0] + run_left
    result = apt_state.check_suite(URL, 1000, {}, NOW + 20 * 86400, run_deadline)
    assert (result["outcome"], result["reason"], result["remote_date"]) == (
        outcome,
        reason,
        None,
    )


def test_check_suite_reads_a_cut_body_from_its_whole_lines(monkeypatch):
    # Cut past the Date line (the 64 KB cap does so on every large InRelease):
    # the date is read, the partial last line is not.
    cut = b"Origin: Debian\nDate: Fri, 18 Dec 2026 10:42:17 UTC\nLabel: Deb"
    answering(monkeypatch, [(200, {}, cut, False)])
    assert apt_state.check_suite(URL, 1000, {}, NOW + 20 * 86400) == (
        apt_state._check_result(
            "modified", "https", status=200, remote_date="2026-12-18T10:42:17Z"
        )
    )
    # A whole body's last line counts, newline or not.
    whole = b"Origin: Debian\nDate: Fri, 18 Dec 2026 10:42:17 UTC"
    answering(monkeypatch, [(200, {}, whole, True)])
    result = apt_state.check_suite(URL, 1000, {}, NOW + 20 * 86400)
    assert result["remote_date"] == "2026-12-18T10:42:17Z"
    # Cut at the cap with no Date before it: no Date, as before.
    monkeypatch.setattr(apt_state, "CHECK_READ_BYTES", 16)
    answering(monkeypatch, [(200, {}, b"Origin: Debian\nX", False)])
    assert apt_state.check_suite(URL, 1000, {}, NOW)["reason"] == "no_date"


def test_check_suite_http_error_and_failure(monkeypatch):
    answering(monkeypatch, [(401, {}, b"")])
    assert apt_state.check_suite(URL, 1000, {}, NOW) == apt_state._check_result(
        "http_error", "https", status=401
    )
    answering(monkeypatch, [apt_state.CheckFailure("dns")])
    assert apt_state.check_suite(URL, 1000, {}, NOW) == apt_state._check_result(
        "error", "https", reason="dns"
    )
    answering(monkeypatch, [(302, {}, b"")])
    assert apt_state.check_suite(URL, 1000, {}, NOW)["status"] == 302


# Value: protects=every redirect status apt follows (301/302/303/307/308);
# fails_when=a status is dropped from _REDIRECTS and a mirror's 307/308
# ships as http_error; why_new=only 301 and 302 were exercised;
# seam=none; no_claim=redirect loops or Location parsing.
@pytest.mark.parametrize("status", [301, 302, 303, 307, 308])
def test_check_suite_follows_redirects(monkeypatch, status):
    calls = answering(
        monkeypatch,
        [
            (status, {"location": "/debian/moved/InRelease"}, b""),
            (304, {}, b""),
        ],
    )
    settings = {"acquire::https::proxy": "http://p:1/"}
    assert apt_state.check_suite(URL, 1000, settings, NOW) == apt_state._check_result(
        "not_modified", "https", status=304
    )
    assert calls[1][0] == "https://deb.debian.org/debian/moved/InRelease"
    assert calls[1][2] == "http://p:1/"


# Value: protects=an https check never follows a redirect to plain http (apt
# refuses it too), and a plain-http suite reports http whatever its hops;
# fails_when=the downgrade is followed or an http->https chain reads https;
# why_new=the other redirect tests stay on one scheme; seam=none;
# no_claim=proxy choice per hop.
def test_check_suite_refuses_a_downgrade_and_keeps_http(monkeypatch):
    calls = answering(
        monkeypatch,
        [(302, {"location": "http://mirror.example/debian/InRelease"}, b"")],
    )
    assert apt_state.check_suite(URL, 1000, {}, NOW) == apt_state._check_result(
        "error", "https", reason="redirect"
    )
    assert len(calls) == 1
    calls = answering(
        monkeypatch,
        [
            (301, {"location": "https://deb.debian.org/x/InRelease"}, b""),
            (304, {}, b""),
        ],
    )
    http_url = "http://deb.debian.org/debian/dists/bookworm/InRelease"
    assert apt_state.check_suite(http_url, 1000, {}, NOW) == apt_state._check_result(
        "not_modified", "http", status=304
    )
    assert calls[1][0] == "https://deb.debian.org/x/InRelease"


# Value: protects=a redirect never leaves the repository's host and port (no
# blind GET to loopback or the local network); fails_when=the origin check is
# dropped; why_new=the other redirect tests stay on one host; seam=none;
# no_claim=DNS rebinding of the repository's own name.
@pytest.mark.parametrize(
    "location",
    [
        "https://127.0.0.1:8080/admin/restart",
        "https://169.254.169.254/latest/",
        "https://deb.debian.org:8443/debian/InRelease",
        "https://other.example/debian/InRelease",
    ],
)
def test_check_suite_never_redirects_to_another_origin(monkeypatch, location):
    calls = answering(monkeypatch, [(302, {"location": location}, b"")])
    assert apt_state.check_suite(URL, 1000, {}, NOW) == apt_state._check_result(
        "skipped", "https", reason="not_checkable", detail="redirect_elsewhere"
    )
    assert len(calls) == 1


def test_check_suite_same_origin_with_an_explicit_default_port(monkeypatch):
    calls = answering(
        monkeypatch,
        [
            (301, {"location": "https://deb.debian.org:443/x/InRelease"}, b""),
            (304, {}, b""),
        ],
    )
    assert apt_state.check_suite(URL, 1000, {}, NOW)["outcome"] == "not_modified"
    assert calls[1][0] == "https://deb.debian.org:443/x/InRelease"


def test_check_suite_timeout_clamped_by_the_run_is_budget(monkeypatch):
    answering(monkeypatch, [apt_state.CheckFailure("timeout")])
    assert apt_state.check_suite(
        URL, 1000, {}, NOW, run_deadline=time.monotonic() + 1
    ) == apt_state._check_result("skipped", "https", reason="budget")
    answering(monkeypatch, [apt_state.CheckFailure("timeout")])
    assert apt_state.check_suite(
        URL, 1000, {}, NOW, run_deadline=time.monotonic() + 100
    ) == apt_state._check_result("error", "https", reason="timeout")


@pytest.mark.parametrize("location", ["ftp://x/InRelease", "https://u:p@x/InRelease"])
def test_check_suite_refuses_a_bad_redirect(monkeypatch, location):
    answering(monkeypatch, [(302, {"location": location}, b"")])
    assert apt_state.check_suite(URL, 1000, {}, NOW) == apt_state._check_result(
        "error", "https", reason="redirect"
    )


def test_check_suite_too_many_redirects(monkeypatch):
    answering(monkeypatch, [(302, {"location": "/again"}, b"")] * 4)
    assert apt_state.check_suite(URL, 1000, {}, NOW)["reason"] == "redirect"
    answering(monkeypatch, [(302, {"location": "/again"}, b"")] * 4)
    http_url = "http://deb.debian.org/debian/dists/bookworm/InRelease"
    assert apt_state.check_suite(http_url, 1000, {}, NOW) == apt_state._check_result(
        "error", "http", reason="redirect"
    )


def test_check_suite_skips_an_unusable_proxy(monkeypatch):
    answering(monkeypatch, [])
    settings = {"acquire::http::proxy": "http://u:p@proxy:1/"}
    assert apt_state.check_suite(URL, 1000, settings, NOW) == apt_state._check_result(
        "skipped", "https", reason="not_checkable", detail="proxy_credentials"
    )


def test_check_suite_out_of_time(monkeypatch):
    answering(monkeypatch, [])
    monkeypatch.setattr(apt_state, "CHECK_TIMEOUT", -1)
    assert apt_state.check_suite(URL, 1000, {}, NOW)["reason"] == "timeout"


def test_new_run_id():
    a, b = apt_state._new_run_id(), apt_state._new_run_id()
    assert len(a) == 32 and a != b


def check_target(key, url=URL, detail=None, scheme="https"):
    return {"key": key, "scheme": scheme, "url": url, "detail": detail, "mtime": 1000}


def test_repository_checks_due():
    checks = apt_state.RepositoryChecks()
    assert checks.due([])
    checks.results = {"a": {}}
    checks.ran_at = time.monotonic()
    assert not checks.due([check_target("a")])
    assert checks.due([check_target("a"), check_target("b")])
    checks.ran_at = time.monotonic() - apt_state.CHECK_INTERVAL
    assert checks.due([check_target("a")])
    checks.clear()
    assert checks.results == {} and checks.run_id is None and checks.ran_at is None


def test_repository_checks_run(monkeypatch):
    seen = []
    monkeypatch.setattr(
        apt_state,
        "check_suite",
        lambda url, mtime, settings, now, run_deadline, key: seen.append(url)
        or {"outcome": "not_modified"},
    )
    monkeypatch.setattr(apt_state, "_new_run_id", lambda: "run")
    monkeypatch.setattr(apt_state, "MAX_CHECKS", 3)
    checks = apt_state.RepositoryChecks()
    targets = [
        check_target("a"),
        check_target("b", url=None, detail="userinfo"),
        check_target("c"),
        check_target("d"),
    ]
    checks.run(targets, {})
    assert seen == [URL, URL]
    assert checks.results == {
        "a": {"outcome": "not_modified"},
        "b": apt_state._check_result(
            "skipped", "https", reason="not_checkable", detail="userinfo"
        ),
        "c": {"outcome": "not_modified"},
    }
    assert checks.run_id == "run"
    assert checks.ran_at is not None
    checks.run([check_target("a")], {}, budget=-1)
    assert checks.results == {
        "a": apt_state._check_result("skipped", "https", reason="budget")
    }


# --- the payload --------------------------------------------------------------


def test_strip_ages():
    value = {"a_age_s": 1, "age_s": 2, "b": [{"c_age_s": 3, "d": 4}], "e": 5}
    assert apt_state._strip_ages(value) == {"b": [{"d": 4}], "e": 5}


def test_payload_hash_ignores_ages_but_not_identities():
    base = apt_state.payload_hash({"x": 1, "y_age_s": 5}, {"stamp": 1})
    assert apt_state.payload_hash({"x": 1, "y_age_s": 9}, {"stamp": 1}) == base
    assert apt_state.payload_hash({"x": 1, "y_age_s": 5}, {"stamp": 2}) != base
    assert apt_state.payload_hash({"x": 2, "y_age_s": 5}, {"stamp": 1}) != base


def test_collect_apt_state_error(monkeypatch):
    monkeypatch.setattr(
        apt_state,
        "_apt_dirs",
        mock.Mock(side_effect=apt_state.AptStateError("apt_failed")),
    )
    assert apt_state.collect_apt_state(apt_state.RepositoryChecks(), True) == {
        "status": "error",
        "reason": "apt_failed",
    }


def fake_state(check_targets=()):
    state = apt_state._State()
    state.suites = [{"key": "k1", "check": None}, {"key": "k2", "check": None}]
    state.check_targets = list(check_targets)
    state.kernel = {"running": "x"}
    return state


def patch_read(monkeypatch, state, sleeps=None):
    monkeypatch.setattr(apt_state, "_apt_dirs", lambda reader: DIRS)
    monkeypatch.setattr(apt_state, "_apt_settings", lambda reader: {})

    def consistent(reader, dirs, sleep):
        if sleeps is not None:
            sleeps.append(sleep)
        return state

    monkeypatch.setattr(apt_state, "_consistent_read", consistent)


def test_collect_apt_state_runs_due_checks(root, monkeypatch):
    patch_read(monkeypatch, fake_state([check_target("k1")]))
    monkeypatch.setattr(
        apt_state, "check_suite", lambda *a, **kw: {"outcome": "not_modified"}
    )
    monkeypatch.setenv("APT_REPOSITORY_CHECKS", "on")
    checks = apt_state.RepositoryChecks()
    payload = apt_state.collect_apt_state(checks, True)
    assert payload["status"] == "ok"
    assert payload["checks"]["enabled"] is True
    assert payload["checks"]["run_id"] == checks.run_id
    assert payload["checks"]["age_s"] == 0
    assert payload["suites"] == [
        {"key": "k1", "check": {"outcome": "not_modified"}},
        {"key": "k2", "check": None},
    ]
    assert "journal_errors" not in payload
    assert "journal_errors" not in payload["truncated"]
    assert list(payload)[0] == "hash"


def test_collect_apt_state_checks_not_due_and_journal(root, monkeypatch):
    put(root, apt_state.PVE_UPDATE_BIN)
    patch_read(monkeypatch, fake_state())
    checks = apt_state.RepositoryChecks()
    checks.run_id = "kept"
    monkeypatch.setattr(checks, "due", lambda targets: False)
    payload = apt_state.collect_apt_state(checks, False, run_checks=True)
    assert payload["checks"] == {"enabled": True, "run_id": "kept", "age_s": None}
    checks.ran_at = time.monotonic()
    payload = apt_state.collect_apt_state(checks, False, run_checks=True)
    assert payload["journal_errors"] is None
    assert payload["truncated"]["journal_errors"] is False


def test_collect_apt_state_dpkg_events(root, monkeypatch):
    """Step 3: the host's dpkg.log (under the root) through the worker's
    DpkgLog, null when it cannot be read, and covered by the hash."""
    patch_read(monkeypatch, fake_state())
    monkeypatch.setattr(apt_state, "_now", lambda: NOW)
    put(
        root,
        apt_state.DPKG_LOG,
        "%s startup archives unpack\n%s install jq:amd64 <none> 1.6-2.1\n"
        % ((time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(NOW - 60)),) * 2),
    )
    dpkg = apt_state.dpkg_events.DpkgLog(str(root / "cursor"))
    payload = apt_state.collect_apt_state(
        apt_state.RepositoryChecks(), True, run_checks=False, dpkg_log=dpkg
    )
    assert [e["name"] for e in payload["dpkg_events"]] == ["jq"]
    assert payload["truncated"]["dpkg_events"] is False
    assert dpkg.pending is not None
    empty = apt_state.collect_apt_state(
        apt_state.RepositoryChecks(),
        True,
        run_checks=False,
        dpkg_log=FakeRead(([], False)),
    )
    assert empty["dpkg_events"] == []
    assert empty["hash"] != payload["hash"]
    failed = apt_state.collect_apt_state(
        apt_state.RepositoryChecks(),
        True,
        run_checks=False,
        dpkg_log=FakeRead((None, False)),
    )
    assert failed["dpkg_events"] is None
    assert failed["hash"] != empty["hash"]


class FakeRead:
    def __init__(self, answer):
        self.answer = answer

    def read(self, now, log_path, localtime_path):
        return self.answer


def test_collect_apt_state_checks_off(root, monkeypatch):
    sleeps = []
    patch_read(monkeypatch, fake_state([check_target("k1")]), sleeps)
    monkeypatch.setenv("APT_REPOSITORY_CHECKS", "off")
    checks = apt_state.RepositoryChecks()
    checks.results = {"k1": {}}
    payload = apt_state.collect_apt_state(checks, True)
    assert payload["checks"] == {"enabled": False, "run_id": None, "age_s": None}
    assert checks.results == {}
    assert all(s["check"] is None for s in payload["suites"])
    assert sleeps == [apt_state._sleep]


def test_sleep(monkeypatch):
    monkeypatch.setattr(apt_state.time, "sleep", lambda s: None)
    assert apt_state._sleep(1) is False


def test_dry_run_payload(monkeypatch):
    monkeypatch.setattr(apt_state, "apt_available", lambda: False)
    assert apt_state.dry_run_payload(True) == {"status": "unavailable"}
    monkeypatch.setattr(apt_state, "apt_available", lambda: True)
    seen = {}

    def collect(checks, journal_readable, sleep, check_budget, dpkg_log):
        seen["args"] = (checks, journal_readable, sleep(30), check_budget)
        seen["dpkg_log"] = dpkg_log
        return {"status": "ok"}

    monkeypatch.setattr(apt_state, "collect_apt_state", collect)
    assert apt_state.dry_run_payload(False) == {"status": "ok"}
    assert isinstance(seen["args"][0], apt_state.RepositoryChecks)
    # In the tick: no lock wait, a short check run.
    assert seen["args"][1:] == (False, False, apt_state.DRY_RUN_CHECK_BUDGET)
    # The last transactions, the cursor neither read nor written.
    assert seen["dpkg_log"].newest is True
    assert seen["dpkg_log"].cursor_path is None


# --- the worker ---------------------------------------------------------------


def test_the_worker_waits_a_duration(monkeypatch):
    """Not until a time of the wall clock, which can be set back meanwhile and
    would hold the hourly read up (#560). It idles without a limit, then wakes
    for the config that asks for a read."""
    worker = apt_state.AptStateWorker(lambda m: {})
    assert isinstance(worker._wake, SignalFlag)
    read = threading.Event()
    monkeypatch.setattr(worker, "cycle", lambda *_args: read.set() or True)
    worker.start()
    try:
        assert not read.wait(0.1)
        worker.update({"apt": True}, True)
        assert read.wait(10)
    finally:
        worker.stop()
        worker.join(10)
    assert not worker.is_alive()


def test_worker_update_wakes_only_when_newly_enabled():
    worker = apt_state.AptStateWorker(lambda m: {})
    assert worker.daemon
    worker._next_run = 99.0
    worker.update({}, True)
    assert not worker._wake.is_set()
    worker.update({"apt": True}, 1)
    assert worker._wake.is_set() and worker._next_run == 0.0
    assert worker._journal_readable is True
    worker._wake.clear()
    worker._next_run = 99.0
    worker.update({"apt": True}, False)
    assert not worker._wake.is_set() and worker._next_run == 99.0
    worker.update({}, False)
    assert worker._enabled is False


def test_worker_message_unavailable_once_a_day(monkeypatch):
    monkeypatch.setattr(apt_state, "apt_available", lambda: False)
    worker = apt_state.AptStateWorker(lambda m: {})
    assert worker.message({}, False) == {"status": "unavailable"}
    worker._unavailable_sent_at = time.monotonic()
    assert worker.message({}, False) is None
    worker._unavailable_sent_at = time.monotonic() - apt_state.UNAVAILABLE_INTERVAL
    assert worker.message({}, False) == {"status": "unavailable"}


def test_worker_message_full_unchanged_and_error(monkeypatch):
    monkeypatch.setattr(apt_state, "apt_available", lambda: True)
    answers = []
    seen = {}

    def collect(checks, journal_readable, sleep, dpkg_log):
        seen["sleep"] = sleep
        seen["dpkg_log"] = dpkg_log
        return answers.pop(0)

    monkeypatch.setattr(apt_state, "collect_apt_state", collect)
    worker = apt_state.AptStateWorker(lambda m: {})
    worker._enabled = True
    worker._unavailable_sent_at = 1.0
    answers.append({"hash": "h", "status": "ok", "suites": []})
    assert worker.message({"apt_state_hash": "other"}, True) == {
        "hash": "h",
        "status": "ok",
        "suites": [],
    }
    assert worker._unavailable_sent_at is None
    assert seen["sleep"] == worker._stop_event.wait
    assert seen["dpkg_log"] is worker._dpkg_log
    answers.append({"hash": "h", "status": "ok", "suites": []})
    assert worker.message({"apt_state_hash": "h"}, True) == {
        "hash": "h",
        "unchanged": True,
    }
    answers.append({"status": "error", "reason": "busy"})
    assert worker.message({}, True) == {"status": "error", "reason": "busy"}


# Value: protects=while dpkg events are pending the full payload goes even
# under the stored hash: the payload stored under it may have reached a
# server that dropped them, and an acknowledged ping would move the cursor
# past them; fails_when=the ping goes with events pending; why_new=review
# R1; seam=collect_apt_state; no_claim=the server's answer.
@pytest.mark.parametrize(
    "events, unchanged", [([{"key": "k"}], False), ([], True), (None, True)]
)
def test_worker_message_never_pings_with_pending_events(monkeypatch, events, unchanged):
    monkeypatch.setattr(apt_state, "apt_available", lambda: True)
    payload = {"hash": "h", "status": "ok", "dpkg_events": events}
    monkeypatch.setattr(apt_state, "collect_apt_state", lambda *a, **k: dict(payload))
    worker = apt_state.AptStateWorker(lambda m: {})
    worker._enabled = True
    message = worker.message({"apt_state_hash": "h"}, True)
    if unchanged:
        assert message == {"hash": "h", "unchanged": True}
    else:
        assert message == payload


def test_worker_cycle(monkeypatch):
    sent = []
    responses = []

    def send(message):
        sent.append(message)
        answer = responses.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return answer

    worker = apt_state.AptStateWorker(send)
    monkeypatch.setattr(worker, "message", mock.Mock(side_effect=RuntimeError("boom")))
    assert worker.cycle({}, True) is False
    monkeypatch.setattr(worker, "message", lambda c, j: None)
    assert worker.cycle({}, True) is True
    monkeypatch.setattr(worker, "message", lambda c, j: {"status": "unavailable"})
    responses.extend([RuntimeError("down"), None, {"ok": True}])
    assert worker.cycle({}, True) is False
    assert worker.cycle({}, True) is False
    assert worker._unavailable_sent_at is None
    assert worker.cycle({}, True) is True
    assert worker._unavailable_sent_at is not None
    monkeypatch.setattr(
        worker, "message", lambda c, j: {"hash": "h", "unchanged": True}
    )
    responses.append({})
    assert worker.cycle({}, True) is True
    assert sent[-1] == {"hash": "h", "unchanged": True}


def test_worker_thread_reads_when_enabled_and_stops(monkeypatch):
    cycles = []
    done = mock.Mock()

    def cycle(config, journal_readable):
        cycles.append((config, journal_readable))
        done()
        return len(cycles) > 1

    worker = apt_state.AptStateWorker(lambda m: {})
    monkeypatch.setattr(worker, "cycle", cycle)
    worker.start()
    try:
        worker.update({"apt": True}, True)
        deadline = time.monotonic() + 5
        while worker._next_run == 0.0 and time.monotonic() < deadline:
            time.sleep(0.01)
        assert cycles == [({"apt": True}, True)]
        # A failed cycle retries after RETRY_INTERVAL, not before.
        assert worker._next_run > time.monotonic() + apt_state.RETRY_INTERVAL - 5
        # Woken while not due: no second read.
        worker._wake.set()
        time.sleep(0.05)
        assert len(cycles) == 1
        # Disabled: idle without a timeout until enabled again.
        worker.update({}, True)
        worker._wake.set()
        time.sleep(0.05)
        worker.update({"apt": True}, False)
        deadline = time.monotonic() + 5
        limit = time.monotonic() + apt_state.RUN_INTERVAL - 5
        while worker._next_run < limit and time.monotonic() < deadline:
            time.sleep(0.01)
        assert cycles[1] == ({"apt": True}, False)
        assert worker._next_run > time.monotonic() + apt_state.RUN_INTERVAL - 5
    finally:
        worker.stop()
        worker.join(timeout=5)
    assert not worker.is_alive()


def test_worker_keeps_its_dpkg_cursor_in_the_config_dir(monkeypatch, tmp_path):
    monkeypatch.setenv("CONFIG_DIR", str(tmp_path))
    worker = apt_state.AptStateWorker(lambda m: {})
    assert worker._dpkg_log.cursor_path == str(tmp_path / "dpkg_log_cursor")
    assert worker._dpkg_log.newest is False


class FakeDpkgLog:
    def __init__(self):
        self.commits = 0
        self.more = False
        self.truncated = False

    def commit(self):
        self.commits += 1
        self.more = self.truncated


# Value: protects=the dpkg cursor moves only once the server said it stored
# the events ({"status": "ok", "dpkg_events": "stored"}) for a full payload or
# an unchanged ping, never on "ignored", a plain ok (a server that predates
# them), an error, an unavailable message, a failed send or nothing sent;
# fails_when=commit moves on any 200; why_new=step 3 cursor rule (agent #351); seam=the send
# function; no_claim=the cursor file itself (tests/test_dpkg_events.py).
def test_worker_cycle_commits_the_dpkg_cursor_only_after_a_stored_payload(
    monkeypatch,
):
    responses = []
    worker = apt_state.AptStateWorker(lambda m: responses.pop(0))
    dpkg = FakeDpkgLog()
    worker._dpkg_log = dpkg
    stored = {"status": "ok", "dpkg_events": "stored"}
    full = {"hash": "h", "status": "ok"}
    unchanged = {"hash": "h", "unchanged": True}
    for message, response, commits in (
        (full, None, 0),
        ({"status": "error", "reason": "busy"}, stored, 0),
        ({"status": "unavailable"}, stored, 0),
        # Answered, not stored: a body over the server's cap, an unknown
        # hash, a host gone.
        (full, {"status": "ignored", "reason": "body_too_large"}, 0),
        # A server that predates the events stores the rest, drops them.
        (full, {"status": "ok", "changed": True}, 0),
        (unchanged, {"status": "ok", "changed": False}, 0),
        (full, stored, 1),
        (unchanged, stored, 2),
    ):
        monkeypatch.setattr(worker, "message", lambda c, j, m=message: m)
        responses.append(response)
        worker.cycle({}, True)
        assert dpkg.commits == commits
    monkeypatch.setattr(worker, "message", lambda c, j: None)
    dpkg.more = True
    assert worker.cycle({}, True) is True
    assert dpkg.commits == 2
    # Nothing committed this cycle: no drain either.
    assert dpkg.more is False


# Value: protects=a read cut at the dpkg events cap is followed by the next
# one DRAIN_INTERVAL later, not an hour; fails_when=the worker ignores
# `more`; why_new=step 3 cap (agent #351); seam=cycle; no_claim=the cap.
def test_worker_drains_dpkg_events_sooner(monkeypatch):
    worker = apt_state.AptStateWorker(lambda m: {})
    dpkg = FakeDpkgLog()
    dpkg.truncated = True
    worker._dpkg_log = dpkg
    worker._enabled = True

    def cycle(config, journal_readable):
        dpkg.commit()
        worker._stop_event.set()
        return True

    monkeypatch.setattr(worker, "cycle", cycle)
    before = time.monotonic()
    worker.run()
    assert dpkg.more is True
    assert (
        before + apt_state.DRAIN_INTERVAL - 5
        < worker._next_run
        < before + apt_state.DRAIN_INTERVAL + 5
    )


class _CountedWake:
    """The worker's wake flag, stopping the worker at its `last` wait."""

    def __init__(self, worker, last):
        self.worker = worker
        self.last = last
        self.timeouts = []

    def wait(self, timeout=None):
        self.timeouts.append(timeout)
        if len(self.timeouts) >= self.last:
            self.worker._stop_event.set()
        return True

    def set(self):
        pass

    def clear(self):
        pass


# Value: protects=apt's hourly schedule after the wake counter (DNF.3 round 2
# #6): one read, then the next RUN_INTERVAL later; fails_when=the counter
# keeps _next_run at 0 with no wake; why_new=the counter; seam=run;
# no_claim=what the read posts.
def test_worker_schedule_unchanged_without_a_wake_mid_cycle(monkeypatch):
    worker = apt_state.AptStateWorker(lambda m: {})
    worker._dpkg_log = FakeDpkgLog()
    worker.update({"apt": True}, False)
    reads = []
    monkeypatch.setattr(worker, "cycle", lambda c, j: reads.append(c) or True)
    worker._wake = _CountedWake(worker, 2)
    before = time.monotonic()
    worker.run()
    assert reads == [{"apt": True}]
    assert (
        before + apt_state.RUN_INTERVAL - 5
        < worker._next_run
        < before + apt_state.RUN_INTERVAL + 5
    )
    assert worker._wake.timeouts[0] == 0.0
    assert apt_state.RUN_INTERVAL - 5 < worker._wake.timeouts[1]


# Value: protects=a wake landing during a read (the key switched off and on
# again) gets its read at once; fails_when=the cycle's schedule overwrites
# the wake's _next_run; why_new=round 2 #6; seam=run; no_claim=package_state.
def test_worker_wake_during_a_cycle_keeps_its_read(monkeypatch):
    worker = apt_state.AptStateWorker(lambda m: {})
    worker._dpkg_log = FakeDpkgLog()
    worker.update({"apt": True}, False)
    reads = []

    def cycle(config, journal_readable):
        reads.append(config)
        if len(reads) == 1:
            worker.update({}, False)
            worker.update({"apt": True, "n": 2}, False)
        return True

    monkeypatch.setattr(worker, "cycle", cycle)
    worker._wake = _CountedWake(worker, 3)
    worker.run()
    assert reads == [{"apt": True}, {"apt": True, "n": 2}]
    assert worker._wake.timeouts[1] == 0.0


def test_worker_stops_while_idle():
    worker = apt_state.AptStateWorker(lambda m: {})
    worker.start()
    worker.stop()
    worker.join(timeout=5)
    assert not worker.is_alive()


# --- review fixes -------------------------------------------------------------


@pytest.mark.parametrize(
    "value",
    [
        "Fri, 31 Dec 9999 23:00:00 -0200",  # past year 9999 in UTC: OverflowError
        "Sat, 01 Jan 0100 00:30:00 +0100",  # a year that is not four digits
        "Thu, 01 Jan 1969 12:00:00 UTC",
    ],
)
def test_iso_date_refuses_years_out_of_range(value):
    """A remote answer is untrusted: a Date that cannot round-trip through
    the ISO form reads as unreadable, never raises."""
    assert apt_state._iso_date(value) is None


def test_parse_release_ignores_sizes_int_cannot_read():
    text = "SHA256:\n a \u00b2 x/one\n b " + "9" * 25 + " x/two\n c 3 x/three\n"
    assert apt_state.parse_release(text) == ({"sha256": ""}, {"x/three": 3})


def test_a_check_that_raises_is_that_suite_protocol_error(monkeypatch):
    def boom(url, mtime, settings, now):
        raise RuntimeError("unexpected answer")

    monkeypatch.setattr(apt_state, "check_suite", boom)
    checks = apt_state.RepositoryChecks()
    checks.run([check_target("a")], {})
    assert checks.results == {
        "a": apt_state._check_result("error", "https", reason="protocol")
    }
    assert checks.ran_at is not None


def test_check_suite_survives_an_out_of_range_remote_date(monkeypatch):
    answering(monkeypatch, [(200, {}, b"Date: Fri, 31 Dec 9999 23:00:00 -0200\n")])
    assert apt_state.check_suite(URL, 1000, {}, NOW) == apt_state._check_result(
        "rejected", "https", status=200, reason="no_date"
    )


def test_worker_posts_nothing_when_stopped_mid_read(monkeypatch):
    monkeypatch.setattr(apt_state, "apt_available", lambda: True)
    worker = apt_state.AptStateWorker(lambda m: {})

    def collect(checks, journal_readable, sleep, dpkg_log):
        worker._stop_event.set()
        return {"status": "error", "reason": "locked"}

    monkeypatch.setattr(apt_state, "collect_apt_state", collect)
    assert worker.message({"apt": True}, True) is None


def test_check_suite_is_bounded_by_the_run(monkeypatch):
    seen = []

    def fetch(url, headers, proxy, timeout, verify, key=None):
        seen.append(timeout)
        return 304, {}, b"", True

    monkeypatch.setattr(apt_state, "_bounded_fetch", fetch)
    monkeypatch.setattr(apt_state, "_ca_bundle", lambda settings: "/ca")
    apt_state.check_suite(URL, 1000, {}, NOW, run_deadline=time.monotonic() + 1)
    assert seen and seen[0] <= 1 + 1e-6  # (now + 1) - now is rounded
    # The run's time ran out, not the repository's: budget, never timeout.
    assert apt_state.check_suite(
        URL, 1000, {}, NOW, run_deadline=time.monotonic() - 1
    ) == apt_state._check_result("skipped", "https", reason="budget")


def test_repository_checks_skip_a_sliver_of_budget(monkeypatch):
    monkeypatch.setattr(apt_state, "check_suite", mock.Mock(side_effect=AssertionError))
    checks = apt_state.RepositoryChecks()
    checks.run([check_target("a")], {}, budget=apt_state.CHECK_MIN_TIME / 2)
    assert checks.results == {
        "a": apt_state._check_result("skipped", "https", reason="budget")
    }


def test_proxy_unknown_when_apt_config_was_unreadable():
    reader = FakeReader(
        {
            DUMP: (
                0,
                'Acquire::http::Proxy::h "DIRECT";\n',
                "W: Unable to read /etc/apt/apt.conf.d/90proxy - open (13: Permission denied)\n",
            )
        }
    )
    settings = apt_state._apt_settings(reader)
    assert settings[apt_state.CONFIG_UNREADABLE] == "1"
    assert apt_state._proxy_for(settings, "https", "h") == (None, "config_unreadable")


@pytest.mark.parametrize(
    "settings,expected",
    [
        # A host-specific setting wins over auto-detection, as in apt.
        (
            {
                "acquire::http::proxy-auto-detect": "/bin/x",
                "acquire::http::proxy::h": "DIRECT",
            },
            (None, None),
        ),
        (
            {
                "acquire::http::proxy-auto-detect": "/bin/x",
                "acquire::http::proxy::h": "http://p:1/",
            },
            ("http://p:1/", None),
        ),
        (
            {
                "acquire::http::proxy-auto-detect": "/bin/x",
                "acquire::http::proxy::other": "DIRECT",
            },
            (None, "proxy_auto_detect"),
        ),
    ],
)
def test_proxy_host_setting_before_auto_detect(settings, expected):
    assert apt_state._proxy_for(settings, "http", "h") == expected


def test_periodic_global_switch_off(root):
    settings = {
        "apt::periodic::enable": "0",
        "apt::periodic::update-package-lists": "1",
    }
    periodic = apt_state._periodic(settings, 1000, {})
    assert periodic["enabled"] is False
    assert periodic["update_package_lists"] == "1"
    assert periodic["interval_s"] == 0
    settings["apt::periodic::enable"] = "00"
    assert apt_state._periodic(settings, 1000, {})["enabled"] is False
    settings["apt::periodic::enable"] = "yes"
    assert apt_state._periodic(settings, 1000, {})["enabled"] is True


def test_journal_errors_at_the_input_cap_are_truncated(root, monkeypatch):
    put(root, apt_state.PVE_UPDATE_BIN)
    monkeypatch.setattr(apt_state, "JOURNAL_MAX_LINES", 2)
    monkeypatch.setattr(apt_state.journal_policy, "unit_allowed", lambda unit: True)
    journal = JOURNAL.replace("--lines 500", "--lines 2")
    lines = [journal_line("1000000", "other"), journal_line("2000000", "other")]
    rows, truncated = apt_state._journal_errors(
        FakeReader({journal: (0, "\n".join(lines), "")}), True, 10, {}
    )
    # No failure line seen, but an older one may have been cut: never a clean [].
    assert rows == [] and truncated is True


def test_sources_parts_prefix_is_a_directory():
    dirs = dict(DIRS, SOURCEPARTS="/etc/apt/sources.list.d/")
    assert not apt_state.is_sources_path("/etc/apt/sources.list.d.bak/x.list", dirs)
    assert not apt_state.is_sources_path("/etc/apt/sources.list.dpkg-old", dirs)


def test_worker_posts_nothing_when_switched_off_mid_read(monkeypatch):
    monkeypatch.setattr(apt_state, "apt_available", lambda: True)
    worker = apt_state.AptStateWorker(lambda m: {})
    worker.update({"apt": True}, True)

    def collect(checks, journal_readable, sleep, dpkg_log):
        worker.update({}, False)
        return {"hash": "h", "status": "ok"}

    monkeypatch.setattr(apt_state, "collect_apt_state", collect)
    assert worker.message({"apt": True}, True) is None


# Value: protects=one repository that hangs never blocks the checks of the
# suites after it, in this run or the next (its own suite reads timeout, then
# stalled while its abandoned fetch runs); fails_when=a process-wide single
# flight or a run-level wait comes back; why_new=controller decision on the
# APT.1 review (deferred item 1); seam=none; no_claim=a real socket.
def test_one_stuck_suite_never_blocks_the_others(monkeypatch):
    import threading

    release = threading.Event()
    asked = []

    def fetch(url, headers, proxy, timeout, verify):
        asked.append(url)
        if "stuck" in url:
            release.wait(5)
        return 304, {}, b"", True

    stuck = "https://stuck.example/debian/dists/a/InRelease"
    healthy = "https://ok.example/debian/dists/b/InRelease"
    monkeypatch.setattr(apt_state, "_fetch", fetch)
    monkeypatch.setattr(apt_state, "_ca_bundle", lambda settings: "/ca")
    monkeypatch.setattr(apt_state, "CHECK_TIMEOUT", 0.1)
    monkeypatch.setattr(apt_state, "FETCH_GRACE", 0)
    monkeypatch.setattr(apt_state, "_stalled_fetches", {}, raising=False)
    targets = [check_target("a", url=stuck), check_target("b", url=healthy)]
    checks = apt_state.RepositoryChecks()
    started = time.monotonic()
    checks.run(targets, {}, budget=5)
    assert time.monotonic() - started < 2
    assert checks.results == {
        "a": apt_state._check_result("error", "https", reason="timeout"),
        "b": apt_state._check_result("not_modified", "https", status=304),
    }
    # Next run, its fetch still stuck: that suite alone is held back.
    checks.run(targets, {}, budget=5)
    assert checks.results == {
        "a": apt_state._check_result("skipped", "https", reason="stalled"),
        "b": apt_state._check_result("not_modified", "https", status=304),
    }
    assert asked == [stuck, healthy, healthy]
    release.set()
    for thread in list(apt_state._stalled_fetches.values()):
        thread.join(5)
    checks.run(targets, {}, budget=5)
    assert checks.results["a"]["outcome"] == "not_modified"
    assert apt_state._stalled_fetches == {}


def test_bounded_fetch_defaults_its_key_to_the_url(monkeypatch):
    monkeypatch.setattr(apt_state, "_fetch", lambda *a: (304, {}, b"", True))
    monkeypatch.setattr(apt_state, "_stalled_fetches", {})
    assert apt_state._bounded_fetch("u", {}, None, 1, True) == (304, {}, b"", True)


# Value: protects=no command can hold the worker thread past the read's
# budget, even one subprocess.run never returns from (a child in
# uninterruptible I/O), and no second command starts behind it;
# fails_when=commands run without a bounded worker; why_new=controller
# decision on the APT.1 review (deferred item 2); seam=none;
# no_claim=a real D-state child.
def test_reader_never_waits_on_a_stuck_command(monkeypatch):
    import threading

    release = threading.Event()
    calls = []

    def run(argv, **kwargs):
        calls.append(argv)
        release.wait(5)
        return subprocess.CompletedProcess(argv, 0, stdout=b"", stderr=b"")

    monkeypatch.setattr(apt_state.subprocess, "run", run)
    monkeypatch.setattr(apt_state, "COMMAND_TIMEOUT", 0.05)
    monkeypatch.setattr(apt_state, "COMMAND_GRACE", 0, raising=False)
    monkeypatch.setattr(apt_state, "_stalled_command", None, raising=False)
    started = time.monotonic()
    with pytest.raises(apt_state.AptStateError) as e:
        apt_state._Reader().run(["x"])
    assert e.value.reason == "timeout"
    assert time.monotonic() - started < 2
    # Single flight: nothing more starts while it still runs.
    assert apt_state.collect_apt_state(
        apt_state.RepositoryChecks(), True, run_checks=False
    ) == {"status": "error", "reason": "timeout"}
    assert calls == [["x"]]
    release.set()
    apt_state._stalled_command.join(5)
    assert apt_state._Reader().run(["y"]) == (0, "", "")


# Value: protects=a plain-http repository's redirect to https on the same
# host (the common upgrade) is followed, and the suite still reads http;
# fails_when=the origin compares the schemes' default ports; why_new=the other
# test writes :80 on both URLs, which no repository does; seam=none;
# no_claim=a real server.
def test_check_suite_follows_http_to_https_on_the_same_host(monkeypatch):
    calls = answering(
        monkeypatch,
        [
            (
                301,
                {"location": "https://deb.debian.org/debian/dists/bookworm/InRelease"},
                b"",
            ),
            (304, {}, b""),
        ],
    )
    http_url = "http://deb.debian.org/debian/dists/bookworm/InRelease"
    assert apt_state.check_suite(http_url, 1000, {}, NOW) == apt_state._check_result(
        "not_modified", "http", status=304
    )
    assert len(calls) == 2
    # A non-default port is still another origin.
    answering(
        monkeypatch,
        [(301, {"location": "https://deb.debian.org:8443/x/InRelease"}, b"")],
    )
    assert (
        apt_state.check_suite(http_url, 1000, {}, NOW)["detail"] == "redirect_elsewhere"
    )


# --- what is pending (step 2) -------------------------------------------------

SEC = "http://security.debian.org/debian-security bookworm-security/main amd64 Packages"
MAIN = "http://deb.debian.org/debian bookworm/main amd64 Packages"
DESCRIPTIONS = {SEC: {"k-sec"}, MAIN: {"k-main", "k-mirror"}}

# Recorded by apt 2.6.2 (tests/fixtures/apt_state/debian_bookworm), trimmed,
# plus a phased version as apt 2.8.4 prints it (ubuntu_noble_phasing).
POLICY_OUT = """libpam0g:
  Installed: 1.5.2-6+deb12u2
  Candidate: 1.5.2-6+deb12u3
  Version table:
     1.5.2-6+deb12u3 500
        500 %s
 *** 1.5.2-6+deb12u2 500
        500 %s
        100 /var/lib/dpkg/status
zlib1g:i386:
  Installed: (none)
  Candidate: (none)
  Version table:
     1:1.2.13.dfsg-1 -1 (phased 30%%)
       1001 %s
stray line
     9.9 500
""" % (SEC, MAIN, MAIN)


def test_split_arch():
    assert apt_state.split_arch("libc6:i386", "amd64") == ("libc6", "i386")
    assert apt_state.split_arch("bash", "amd64") == ("bash", "amd64")
    assert apt_state.split_arch("odd:", "amd64") == ("odd:", "amd64")


def test_parse_policy():
    rows = apt_state.parse_policy("  orphan line\n" + POLICY_OUT, DESCRIPTIONS, "amd64")
    assert set(rows) == {("libpam0g", "amd64"), ("zlib1g", "i386")}
    pam = rows[("libpam0g", "amd64")]
    assert pam["installed"] == "1.5.2-6+deb12u2"
    assert pam["candidate"] == "1.5.2-6+deb12u3"
    assert pam["versions"] == [
        {
            "version": "1.5.2-6+deb12u3",
            "priority": 500,
            "phased": None,
            "keys": {"k-sec"},
        },
        # The dpkg status line names no repository.
        {
            "version": "1.5.2-6+deb12u2",
            "priority": 500,
            "phased": None,
            "keys": {"k-main", "k-mirror"},
        },
    ]
    zlib = rows[("zlib1g", "i386")]
    assert zlib["installed"] is None and zlib["candidate"] is None
    assert zlib["versions"] == [
        {
            "version": "1:1.2.13.dfsg-1",
            "priority": -1,
            "phased": 30,
            "keys": {"k-main", "k-mirror"},
        }
    ]
    # A source line before any version of its package adds nothing.
    rows = apt_state.parse_policy("x:\n        500 %s\n" % MAIN, DESCRIPTIONS, "amd64")
    assert rows[("x", "amd64")]["versions"] == []


def test_parse_policy_merges_a_version_listed_twice():
    # apt lists one version string twice when two builds of it differ: one
    # entry, the sources of both, the higher priority, so the versions sent
    # stay unique and an Inst row's `to` gets every key.
    text = (
        "foo:\n  Installed: 1.0\n  Candidate: 2.0\n  Version table:\n"
        "     2.0 500\n        500 B\n     2.0 990 (phased 30%)\n        990 C\n"
        " *** 1.0 100\n        100 /var/lib/dpkg/status\n"
        "     1.0 500\n        500 D\n"
    )
    descriptions = {"B": {"kb"}, "C": {"kc"}, "D": {"kd"}}
    row = apt_state.parse_policy(text, descriptions, "amd64")[("foo", "amd64")]
    assert apt_state._policy_versions(row) == [
        {"version": "2.0", "priority": 990, "phased": 30, "keys": ["kb", "kc"]},
        {"version": "1.0", "priority": 500, "phased": None, "keys": ["kd"]},
    ]


SIMULATED = """NOTE: This is only a simulation!
Reading package lists...
The following packages have been kept back:
  libpam0g zlib1g:i386
The following upgrades have been deferred due to phasing:
  nftables
The following packages will be upgraded:
  libzstd1 tzdata
Inst libzstd1 [1.5.4+dfsg2-5] (1.5.4+dfsg2-5+deb12u1 Debian-Security:12/oldstable-security [amd64])
Inst libpam-modules-bin [1.5.2-6+deb12u2] (1.5.2-6+deb12u3 Debian-Security:12/oldstable-security [amd64]) [libpam-modules:amd64 on libpam-modules-bin:amd64] [libpam-modules:amd64 ]
Inst tzdata [2026b-0+deb12u1] (2026f-0+deb12u1 Debian-Security:12/oldstable-security [all])
Inst linux-image-6.1.0-29-amd64 (6.1.0-29 Debian-Security:12/oldstable-security, Debian:12.15/oldstable [amd64])
Inst libc6:i386 [2.36-9] (2.36-9+deb12u14 Debian:12.15/oldstable [i386])
Inst garbled
Remv libold [1]
Conf libzstd1 (1.5.4+dfsg2-5+deb12u1 Debian-Security:12/oldstable-security [amd64])
"""


def test_parse_upgrade():
    install, kept, phasing = apt_state.parse_upgrade(SIMULATED, "amd64")
    assert install == [
        ("libzstd1", "amd64", "1.5.4+dfsg2-5", "1.5.4+dfsg2-5+deb12u1"),
        ("libpam-modules-bin", "amd64", "1.5.2-6+deb12u2", "1.5.2-6+deb12u3"),
        # An Architecture: all package is filed under the native one.
        ("tzdata", "amd64", "2026b-0+deb12u1", "2026f-0+deb12u1"),
        ("linux-image-6.1.0-29-amd64", "amd64", None, "6.1.0-29"),
        ("libc6", "i386", "2.36-9", "2.36-9+deb12u14"),
    ]
    assert kept == [("libpam0g", "amd64"), ("zlib1g", "i386")]
    assert phasing == [("nftables", "amd64")]


def test_parse_upgrade_apt3_headers_and_show_versions():
    # APT::Output-Version 30 (apt 3.0's `apt`, or an apt.conf setting it) and
    # APT::Get::Show-Versions.
    text = (
        "Not upgrading yet due to phasing:\n"
        "  nftables  libnftables1\n"
        "\n"
        "Not upgrading:\n"
        "   bsdutils (1:2.39.3-9ubuntu6.6 => 1:2.39.3-9ubuntu6.7)\n"
        "Upgrading:\n"
        "  tzdata\n"
        "Summary:\n"
        "  Upgrading: 1, Installing: 0, Removing: 0, Not Upgrading: 3\n"
    )
    install, kept, phasing = apt_state.parse_upgrade(text, "amd64")
    assert install == []
    assert kept == [("bsdutils", "amd64")]
    assert phasing == [("nftables", "amd64"), ("libnftables1", "amd64")]


def table_row(installed, candidate, versions):
    return {
        "installed": installed,
        "candidate": candidate,
        "versions": [
            {"version": v, "priority": 500, "phased": None, "keys": set(k)}
            for v, k in versions
        ],
    }


def test_policy_versions_keeps_installed_candidate_and_newest():
    row = table_row("1", "2", [("4", ["b", "a"]), ("3", []), ("2", ["c"]), ("1", [])])
    assert [v["version"] for v in apt_state._policy_versions(row)] == ["4", "2", "1"]
    assert apt_state._policy_versions(row)[0]["keys"] == ["a", "b"]
    assert apt_state._policy_versions(table_row(None, None, [])) == []


def test_keys_are_capped(monkeypatch):
    monkeypatch.setattr(apt_state, "MAX_VERSION_KEYS", 2)
    assert apt_state._keys({"keys": {"c", "a", "b"}}) == ["a", "b"]


PENDING_DIRS = dict(DIRS, ARCH="amd64")


def pending(answers, installed, descriptions=None):
    reader = FakeReader(answers)
    result = apt_state._read_pending(
        reader, installed, descriptions or DESCRIPTIONS, PENDING_DIRS
    )
    return result, reader.calls


def test_read_pending():
    policy_out = POLICY_OUT + (
        "libzstd1:\n  Installed: 1.5.4+dfsg2-5\n  Candidate: 1.5.4+dfsg2-5+deb12u1\n"
        "  Version table:\n     1.5.4+dfsg2-5+deb12u1 500\n        500 %s\n" % SEC
    )
    names = (
        "libzstd1 libpam-modules-bin tzdata linux-image-6.1.0-29-amd64 "
        "libc6:i386 libpam0g zlib1g:i386"
    )
    answers = {
        SIMULATE: (0, SIMULATED, ""),
        POLICY + " " + names: (0, policy_out, ""),
    }
    (policy, upgrade), calls = pending(
        answers, ["libc6:i386", "libpam0g", "libzstd1", "zlib1g:i386"]
    )
    # Inst names first, each once (libc6:i386 as dpkg names it).
    assert calls == [SIMULATE, POLICY + " " + names]
    assert policy["truncated"] is False
    assert [(r["name"], r["arch"]) for r in policy["rows"]] == [
        ("libpam0g", "amd64"),
        ("libzstd1", "amd64"),
        ("zlib1g", "i386"),
    ]
    assert policy["rows"][0] == {
        "name": "libpam0g",
        "arch": "amd64",
        "installed": "1.5.2-6+deb12u2",
        "candidate": "1.5.2-6+deb12u3",
        "versions": [
            {
                "version": "1.5.2-6+deb12u3",
                "priority": 500,
                "phased": None,
                "keys": ["k-sec"],
            },
            {
                "version": "1.5.2-6+deb12u2",
                "priority": 500,
                "phased": None,
                "keys": ["k-main", "k-mirror"],
            },
        ],
    }
    by_name = {r["name"]: r for r in upgrade["install"]}
    assert by_name["libzstd1"] == {
        "name": "libzstd1",
        "arch": "amd64",
        "from": "1.5.4+dfsg2-5",
        "to": "1.5.4+dfsg2-5+deb12u1",
        "keys": ["k-sec"],
    }
    # No policy row, or no row for that version: no key.
    assert by_name["tzdata"]["keys"] == []
    assert [r["name"] for r in upgrade["install"]] == sorted(by_name)
    assert upgrade["kept_back"] == [
        {"name": "libpam0g", "arch": "amd64"},
        {"name": "zlib1g", "arch": "i386"},
    ]
    assert upgrade["phasing"] == [{"name": "nftables", "arch": "amd64"}]
    assert upgrade["truncated"] == {
        "install": False,
        "kept_back": False,
        "phasing": False,
    }


def test_read_pending_version_not_in_policy():
    text = "Inst a [1] (3 Origin:1/s [amd64])\n"
    out = "a:\n  Installed: 1\n  Candidate: 2\n  Version table:\n     2 500\n"
    (policy, upgrade), _calls = pending(
        {SIMULATE: (0, text, ""), POLICY + " a": (0, out, "")}, ["a"]
    )
    assert upgrade["install"][0]["keys"] == []


# Value: protects=a foreign-arch package dist-upgrade would newly install is
# asked from apt-cache policy as name:arch, so its Inst row carries the keys of
# the repositories offering that arch's version; fails_when=_read_pending asks
# the bare name (apt then answers the native package, the (name, i386) lookup
# misses and the row ships keys [] -- "from no repository"); why_new=every Inst
# row of a foreign arch in the unit tests and recorded scenarios is already
# installed (libc6:i386), so the name:arch fallback is never what decides the
# row; seam=none; no_claim=what apt itself prints for an unknown name:arch
def test_read_pending_new_foreign_arch_package_is_asked_by_name_and_arch():
    text = "Inst libnew:i386 (2 Origin:1/s [i386])\n"
    out = (
        "libnew:i386:\n  Installed: (none)\n  Candidate: 2\n  Version table:\n"
        "     2 500\n        500 %s\n" % MAIN
    )
    (policy, upgrade), calls = pending(
        {SIMULATE: (0, text, ""), POLICY + " libnew:i386 a": (0, out, "")}, ["a"]
    )
    assert calls == [SIMULATE, POLICY + " libnew:i386 a"]
    assert upgrade["install"] == [
        {
            "name": "libnew",
            "arch": "i386",
            "from": None,
            "to": "2",
            "keys": ["k-main", "k-mirror"],
        }
    ]


def test_read_pending_simulation_fails():
    (policy, upgrade), calls = pending(
        {SIMULATE: (100, "", "E: Unmet dependencies."), POLICY + " a": (0, "", "")},
        ["a"],
    )
    assert upgrade is None
    assert policy == {"rows": [], "truncated": False}


def test_read_pending_policy_fails():
    text = "Inst a [1] (2 Origin:1/s [amd64])\n"
    (policy, upgrade), _calls = pending(
        {SIMULATE: (0, text, ""), POLICY + " a": (100, "", "E: x")}, []
    )
    assert policy is None
    # Unknown, never "from no repository".
    assert upgrade["install"][0]["keys"] is None


def test_read_pending_command_failure_voids_its_section_only(monkeypatch):
    # A timeout or a command that cannot start makes its own section unknown
    # (what step 1 read still ships), logged at error once per message, then
    # at debug while it repeats; a success clears it.
    lines = []
    monkeypatch.setattr(
        apt_state, "log", lambda m, level="info": lines.append((level, m))
    )
    answers = {
        SIMULATE: apt_state.AptStateError("timeout"),
        POLICY + " a": (100, "", "W: w\nE: Unable to read http://u:pw@p:1/x\nE: two"),
    }
    assert pending(answers, ["a"])[0] == (None, None)
    assert pending(answers, ["a"])[0] == (None, None)
    answers[POLICY + " a"] = (100, "", "")
    pending(answers, ["a"])
    answers[SIMULATE] = (0, "", "")
    answers[POLICY + " a"] = (0, "", "")
    pending(answers, ["a"])
    answers[SIMULATE] = apt_state.AptStateError("timeout")
    pending(answers, ["a"])
    assert lines == [
        ("error", "apt_state: upgrade not read: timeout"),
        (
            "error",
            "apt_state: policy not read: E: Unable to read http://u:[REDACTED]@p:1/x",
        ),
        ("debug", "apt_state: upgrade not read: timeout"),
        (
            "debug",
            "apt_state: policy not read: E: Unable to read http://u:[REDACTED]@p:1/x",
        ),
        ("debug", "apt_state: upgrade not read: timeout"),
        ("error", "apt_state: policy not read: exit status 100"),
        ("error", "apt_state: upgrade not read: timeout"),
    ]


def test_read_pending_nothing_installed():
    # No name: `apt-cache policy` alone would list every package file.
    (policy, upgrade), calls = pending({SIMULATE: (0, "", "")}, [])
    assert calls == [SIMULATE]
    assert policy == {"rows": [], "truncated": False}
    assert upgrade["install"] == []


def test_read_pending_caps(monkeypatch):
    monkeypatch.setattr(apt_state, "MAX_POLICY", 2)
    monkeypatch.setattr(apt_state, "MAX_UPGRADE", 1)
    monkeypatch.setattr(apt_state, "MAX_KEPT_BACK", 1)
    monkeypatch.setattr(apt_state, "MAX_PHASING", 1)
    text = (
        # Out of order: the lists are sorted by name, then capped.
        "The following packages have been kept back:\n  k2 k1 k2\n"
        "The following upgrades have been deferred due to phasing:\n  p2 p1\n"
        "Inst b [1] (2 O:1/s [amd64])\nInst a [1] (2 O:1/s [amd64])\n"
    )
    out = "".join(
        "%s:\n  Installed: 1\n  Candidate: 2\n  Version table:\n" % n
        for n in ("a", "b", "c")
    )
    (policy, upgrade), calls = pending(
        {SIMULATE: (0, text, ""), POLICY + " b a": (0, out, "")}, ["c", "d"]
    )
    # The Inst names are asked first: the cap cuts installed names.
    assert calls[1] == POLICY + " b a"
    assert policy["truncated"] is True
    assert [r["name"] for r in policy["rows"]] == ["a", "b"]
    assert upgrade["install"] == [
        {"name": "a", "arch": "amd64", "from": "1", "to": "2", "keys": []}
    ]
    assert upgrade["kept_back"] == [{"name": "k1", "arch": "amd64"}]
    assert upgrade["phasing"] == [{"name": "p1", "arch": "amd64"}]
    assert upgrade["truncated"] == {"install": True, "kept_back": True, "phasing": True}


def test_read_pending_rows_cap(monkeypatch):
    # apt answering more rows than names asked is cut too.
    monkeypatch.setattr(apt_state, "MAX_POLICY", 1)
    out = "a:\n  Installed: 1\nb:\n  Installed: 1\n"
    (policy, _upgrade), _calls = pending(
        {SIMULATE: (0, "", ""), POLICY + " a": (0, out, "")}, ["a"]
    )
    assert [r["name"] for r in policy["rows"]] == ["a"]
    assert policy["truncated"] is True


def test_section_hash_and_with_hash():
    section = {"rows": [], "truncated": False}
    digest = apt_state.section_hash(section)
    assert digest == hashlib.sha256(b'{"rows":[],"truncated":false}').hexdigest()
    assert apt_state._with_hash(section) == {"hash": digest, **section}
    assert apt_state._with_hash(None) is None


def test_payload_hash_counts_a_section_by_its_hash():
    full = {"x": 1, "policy": {"hash": "p", "rows": [1]}, "upgrade": None}
    same = {"x": 1, "policy": {"hash": "p", "unchanged": True}, "upgrade": None}
    other = {"x": 1, "policy": {"hash": "q", "rows": [1]}, "upgrade": None}
    assert apt_state.payload_hash(full, {}) == apt_state.payload_hash(same, {})
    assert apt_state.payload_hash(full, {}) != apt_state.payload_hash(other, {})
    # The payload itself is left whole.
    assert full["policy"] == {"hash": "p", "rows": [1]}


def test_unchanged_sections():
    payload = {
        "hash": "h",
        "policy": {"hash": "p", "rows": []},
        "upgrade": {"hash": "u", "install": []},
    }
    config = {"apt_policy_hash": "p", "apt_upgrade_hash": "other"}
    assert apt_state.unchanged_sections(payload, config) == {
        "hash": "h",
        "policy": {"hash": "p", "unchanged": True},
        "upgrade": {"hash": "u", "install": []},
    }
    assert payload["policy"] == {"hash": "p", "rows": []}
    assert apt_state.unchanged_sections(payload, {}) == payload
    nulls = {"hash": "h", "policy": None, "upgrade": None}
    assert apt_state.unchanged_sections(nulls, config) == nulls


def test_parse_policy_merge_keeps_the_first_phased():
    text = "foo:\n  Version table:\n     2.0 500 (phased 30%)\n     2.0 500 (phased 10%)\n     2.0 500\n"
    row = apt_state.parse_policy(text, {}, "amd64")[("foo", "amd64")]
    assert [v["phased"] for v in row["versions"]] == [30]


def test_sections_stored():
    payload = {"policy": {"hash": "p"}, "upgrade": None}
    assert apt_state.sections_stored(payload, {"apt_policy_hash": "p"})
    assert not apt_state.sections_stored(payload, {"apt_policy_hash": "q"})
    # A server that stores no section does not hold the payload back.
    assert apt_state.sections_stored(payload, {})
    assert apt_state.sections_stored({"status": "ok"}, {})


def test_worker_message_sends_a_section_stored_under_another_hash(monkeypatch):
    # The payload hash covers a section by its hash only: when the server
    # kept another content (apt_policy_hash names it), a payload hash it
    # stored must not skip the section for good.
    monkeypatch.setattr(apt_state, "apt_available", lambda: True)
    payload = {"hash": "h", "status": "ok", "policy": {"hash": "p", "rows": [1]}}
    monkeypatch.setattr(apt_state, "collect_apt_state", lambda *a, **kw: payload)
    worker = apt_state.AptStateWorker(lambda m: {})
    worker._enabled = True
    assert (
        worker.message({"apt_state_hash": "h", "apt_policy_hash": "q"}, True) == payload
    )
    assert worker.message({"apt_state_hash": "h", "apt_policy_hash": "p"}, True) == {
        "hash": "h",
        "unchanged": True,
    }


def test_worker_message_sends_an_unchanged_section(monkeypatch):
    monkeypatch.setattr(apt_state, "apt_available", lambda: True)
    payload = {"hash": "h", "status": "ok", "policy": {"hash": "p", "rows": [1]}}
    monkeypatch.setattr(apt_state, "collect_apt_state", lambda *a, **kw: payload)
    worker = apt_state.AptStateWorker(lambda m: {})
    worker._enabled = True
    assert worker.message({"apt_policy_hash": "p"}, True) == {
        "hash": "h",
        "status": "ok",
        "policy": {"hash": "p", "unchanged": True},
    }


def test_collect_apt_state_ships_the_sections(root, monkeypatch):
    state = fake_state()
    state.policy = {"rows": [], "truncated": False}
    patch_read(monkeypatch, state)
    payload = apt_state.collect_apt_state(
        apt_state.RepositoryChecks(), True, run_checks=False
    )
    assert payload["policy"] == {
        "hash": apt_state.section_hash(state.policy),
        "rows": [],
        "truncated": False,
    }
    assert payload["upgrade"] is None
