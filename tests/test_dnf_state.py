"""Unit tests for fivenines_agent/dnf_state.py (DNF.3).

The end-to-end payloads are pinned by tests/test_rpm_state_contract.py, which
replays recorded dnf output through the reader; these tests cover each rule
and failure path on its own.
"""

import hashlib
import json
import os
import re
import subprocess
import sys
import threading
import time
import types

import pytest

from fivenines_agent import apt_state, dnf_state
from tests.dnf_state_replay import load_contract, replayed

pytestmark = pytest.mark.skipif(
    sys.platform == "win32", reason="dnf_state reads Red Hat-family hosts"
)

FIXTURES = os.path.join(os.path.dirname(__file__), "fixtures", "dnf_state")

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


class FakeReader:
    """A _Reader answering by argv: a (rc, stdout, stderr) tuple, an
    exception (raised), or absent (command_failed, a command not found)."""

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


def repo(repo_id="r", **attrs):
    r = dnf_state._Repo(repo_id, attrs.pop("name", "R"))
    for k, v in attrs.items():
        setattr(r, k, v)
    return r


LISTING4 = " ".join(dnf_state._dnf(4, "repolist", "--all", "-v"))
LISTING5 = " ".join(dnf_state.dnf5_listing_argv(dnf_state.DNF5_CACHE))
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
BOOT = " ".join(dnf_state.BOOT_ARGV)
TIMER = " ".join(dnf_state.TIMER_ARGV)
SERVICE = " ".join(dnf_state.SERVICE_ARGV)


def owner_argv(path):
    return " ".join(["rpm", "-qf", "--qf", dnf_state.OWNER_QF, path])


def name_argv(path):
    return " ".join(["rpm", "-qf", "--qf", dnf_state.NAME_QF, path])


# --- the system ---------------------------------------------------------------


def test_read_os_release(root):
    assert dnf_state.read_os_release() == {}
    put(root, "/usr/lib/os-release", 'ID="rocky"\nID_LIKE="rhel centos fedora"\n')
    assert dnf_state.read_os_release() == {
        "ID": "rocky",
        "ID_LIKE": "rhel centos fedora",
    }
    put(root, "/etc/os-release", "ID=fedora\nVERSION_ID=45\nNAME='Fedora'\n# x\nX\n")
    assert dnf_state.read_os_release() == {"ID": "fedora", "VERSION_ID": "45"}


def test_read_os_release_there_but_unreadable_is_unknown(root, monkeypatch):
    """An os-release that exists but cannot be read is an unknown system,
    never one outside the family (whose `unavailable` clears the server's
    state)."""
    os.makedirs(os.path.join(str(root), dnf_state.OS_RELEASE.lstrip("/")))
    assert dnf_state.read_os_release() is None
    put(root, dnf_state.OS_RELEASE_FALLBACK, "ID=rocky\n")
    assert dnf_state.read_os_release() == {"ID": "rocky"}


def test_detect_an_unreadable_os_release_is_an_error(monkeypatch, tmp_path):
    found = {}
    monkeypatch.setattr(dnf_state, "_which", _found(found))
    monkeypatch.setattr(dnf_state, "read_os_release", lambda: None)
    assert dnf_state.detect() == ("error", None)
    found["dnf5"] = "/usr/bin/dnf5"
    assert dnf_state.detect() == ("error", 5)
    (tmp_path / "dnf-3").write_text("")
    found["dnf"] = str(tmp_path / "dnf-3")
    assert dnf_state.detect() == ("error", 4)


def test_collect_an_unreadable_os_release_is_an_error(monkeypatch):
    def read(*args):
        raise dnf_state.DnfStateError("dnf_failed")

    monkeypatch.setattr(dnf_state, "_consistent_read", read)
    monkeypatch.setattr(dnf_state, "read_os_release", lambda: None)
    checks = dnf_state.RepositoryChecks()
    assert dnf_state.collect(checks, 4, run_checks=False) == {
        "status": "error",
        "reason": "command_failed",
        "manager": "dnf",
        "dnf_version": 4,
    }


@pytest.mark.parametrize(
    "osr,family,yum",
    [
        (
            {"ID": "rocky", "ID_LIKE": "rhel centos fedora", "VERSION_ID": "9.9"},
            True,
            False,
        ),
        ({"ID": "centos", "ID_LIKE": "rhel fedora", "VERSION_ID": "7"}, True, True),
        ({"ID": "rhel", "VERSION_ID": "8.10"}, True, False),
        ({"ID": "ol", "ID_LIKE": "fedora", "VERSION_ID": "7.9"}, True, True),
        ({"ID": "ol", "ID_LIKE": "fedora", "VERSION_ID": "9.7"}, True, False),
        (
            {"ID": "scientific", "ID_LIKE": "rhel centos fedora", "VERSION_ID": "6.10"},
            True,
            True,
        ),
        (
            {"ID": "amzn", "ID_LIKE": "centos rhel fedora", "VERSION_ID": "2"},
            True,
            True,
        ),
        ({"ID": "amzn", "ID_LIKE": "fedora", "VERSION_ID": "2023"}, True, False),
        ({"ID": "fedora", "VERSION_ID": "7"}, True, False),
        ({"ID": "rhel"}, True, False),
        ({"ID": "debian", "VERSION_ID": "12"}, False, False),
        ({}, False, False),
    ],
)
def test_family_and_yum_releases(osr, family, yum):
    assert dnf_state.rpm_family(osr) is family
    assert dnf_state.yum_release(osr) is yum


def _found(paths):
    """_which over a dict of name -> path."""
    return lambda name: paths.get(name)


def test_detect(monkeypatch, tmp_path):
    found = {}
    monkeypatch.setattr(dnf_state, "_which", _found(found))
    monkeypatch.setattr(dnf_state, "_euid", lambda: 1000)
    osr = {"ID": "rocky", "ID_LIKE": "rhel", "VERSION_ID": "9"}
    monkeypatch.setattr(dnf_state, "read_os_release", lambda: osr)
    assert dnf_state.detect() == ("dnf", None)
    found["yum"] = "/usr/bin/yum"
    assert dnf_state.detect() == ("yum", None)
    dnf4 = tmp_path / "dnf-3"
    dnf4.write_text("")
    (tmp_path / "dnf").symlink_to(dnf4)
    found["dnf"] = str(tmp_path / "dnf")
    assert dnf_state.detect() == ("dnf", 4)
    # Fedora 40 with the optional dnf5 beside dnf 4: the system's dnf is 4.
    found["dnf5"] = str(tmp_path / "dnf5")
    assert dnf_state.detect() == ("dnf", 4)
    # Fedora 41+: dnf is dnf5.
    (tmp_path / "dnf5").write_text("")
    (tmp_path / "dnf").unlink()
    (tmp_path / "dnf").symlink_to(tmp_path / "dnf5")
    assert dnf_state.detect() == ("dnf", 5)
    # dnf5 alone.
    del found["dnf"]
    assert dnf_state.detect() == ("dnf", 5)
    osr.clear()
    osr.update(ID="debian")
    assert dnf_state.detect() is None


def test_detect_never_reads_dnf_as_root(monkeypatch):
    """Run as root, dnf takes its own lock and writes its cache and log: the
    reader posts unavailable naming dnf, whatever is on PATH."""
    monkeypatch.setattr(dnf_state, "_which", _found({"dnf": "/usr/bin/dnf"}))
    monkeypatch.setattr(dnf_state, "_euid", lambda: 0)
    monkeypatch.setattr(
        dnf_state,
        "read_os_release",
        lambda: {"ID": "rocky", "ID_LIKE": "rhel", "VERSION_ID": "9"},
    )
    assert dnf_state.detect() == ("dnf", None)


def test_euid(monkeypatch):
    monkeypatch.setattr(dnf_state.os, "geteuid", lambda: 42, raising=False)
    assert dnf_state._euid() == 42
    monkeypatch.delattr(dnf_state.os, "geteuid")
    assert dnf_state._euid() is None


@pytest.mark.parametrize(
    "osr",
    [
        {"ID": "ol", "ID_LIKE": "fedora", "VERSION_ID": "7.9"},
        {"ID": "centos", "ID_LIKE": "rhel fedora", "VERSION_ID": "7"},
        {"ID": "rhel", "ID_LIKE": "fedora", "VERSION_ID": "7.9"},
        {"ID": "scientific", "ID_LIKE": "rhel centos fedora", "VERSION_ID": "7.9"},
        {"ID": "amzn", "ID_LIKE": "centos rhel fedora", "VERSION_ID": "2"},
    ],
)
@pytest.mark.parametrize("found", [set(), {"dnf"}, {"dnf", "dnf5", "yum"}])
def test_a_yum_system_is_never_read_as_dnf(monkeypatch, osr, found):
    # EPEL's dnf 0.6 on PATH (or nothing at all) changes nothing.
    monkeypatch.setattr(
        dnf_state, "_which", _found({n: "/usr/bin/" + n for n in found})
    )
    monkeypatch.setattr(dnf_state, "_euid", lambda: 0)
    monkeypatch.setattr(dnf_state, "read_os_release", lambda: osr)
    assert dnf_state.detect() == ("yum", None)


def test_which_uses_the_clean_path(monkeypatch):
    monkeypatch.setattr(dnf_state.shutil, "which", lambda name, path: path)
    monkeypatch.setattr(dnf_state, "get_clean_env", lambda: {"PATH": "/p"})
    assert dnf_state._which("dnf") == "/p"
    monkeypatch.setattr(dnf_state.shutil, "which", lambda name, path: None)
    assert dnf_state._which("dnf") is None


def test_dnf_requested():
    assert dnf_state.dnf_requested({"dnf": True})
    assert not dnf_state.dnf_requested({"dnf": False})
    assert not dnf_state.dnf_requested({"apt": True})
    assert not dnf_state.dnf_requested(None)


def test_naming():
    assert dnf_state.naming(5) == {"manager": "dnf", "dnf_version": 5}


# --- _Reader ------------------------------------------------------------------


def test_reader_runs_in_c_and_utc(monkeypatch):
    seen = {}

    def run(argv, **kwargs):
        seen.update(kwargs)
        return subprocess.CompletedProcess(argv, 3, stdout=b"o\xff", stderr=b"e")

    monkeypatch.setattr(dnf_state.subprocess, "run", run)
    assert dnf_state._Reader().run(["x"]) == (3, "o\ufffd", "e")
    assert seen["env"]["LC_ALL"] == "C"
    assert seen["env"]["TZ"] == "UTC"
    assert seen["timeout"] == dnf_state.COMMAND_TIMEOUT
    assert seen["env"].get("XDG_STATE_HOME") == os.environ.get("XDG_STATE_HOME")
    # dnf5's user state and cache go to the read's private home.
    dnf_state._Reader(home="/tmp/h").run(["x"])
    assert seen["env"]["XDG_STATE_HOME"] == "/tmp/h/state"
    assert seen["env"]["XDG_CACHE_HOME"] == "/tmp/h/cache"


def test_reader_refuses_past_its_deadline():
    with pytest.raises(dnf_state.DnfStateError) as e:
        dnf_state._Reader(budget=-1).run(["x"])
    assert e.value.reason == "timeout"


@pytest.mark.parametrize(
    "error,reason",
    [
        (subprocess.TimeoutExpired(["x"], 1), "timeout"),
        (FileNotFoundError("x"), "command_failed"),
    ],
)
def test_reader_maps_failures(monkeypatch, error, reason):
    def run(argv, **kwargs):
        raise error

    monkeypatch.setattr(dnf_state.subprocess, "run", run)
    with pytest.raises(dnf_state.DnfStateError) as e:
        dnf_state._Reader().run(["x"])
    assert e.value.reason == reason


def test_reader_optional(monkeypatch):
    answers = {"ok": (0, "out", ""), "bad": (1, "out", "")}
    reader = FakeReader(answers)
    assert reader.optional(["ok"]) == "out"
    assert reader.optional(["bad"]) is None
    assert reader.optional(["missing"]) is None
    reader.answers["slow"] = dnf_state.DnfStateError("timeout")
    with pytest.raises(dnf_state.DnfStateError):
        reader.optional(["slow"])


def test_reader_never_waits_on_a_stuck_command(monkeypatch):
    release = threading.Event()
    calls = []

    def run(argv, **kwargs):
        calls.append(argv)
        release.wait(5)
        return subprocess.CompletedProcess(argv, 0, stdout=b"", stderr=b"")

    monkeypatch.setattr(dnf_state.subprocess, "run", run)
    monkeypatch.setattr(dnf_state, "COMMAND_TIMEOUT", 0.05)
    monkeypatch.setattr(dnf_state, "COMMAND_GRACE", 0)
    monkeypatch.setattr(dnf_state, "_stalled_command", None)
    started = time.monotonic()
    with pytest.raises(dnf_state.DnfStateError) as e:
        dnf_state._Reader().run(["x"])
    assert e.value.reason == "timeout"
    assert time.monotonic() - started < 2
    # Single flight: nothing more starts while it still runs.
    with pytest.raises(dnf_state.DnfStateError):
        dnf_state._Reader().run(["y"])
    assert calls == [["x"]]
    release.set()
    dnf_state._stalled_command.join(5)
    assert dnf_state._Reader().run(["y"]) == (0, "", "")


# --- times --------------------------------------------------------------------


def test_parse_ctime():
    assert dnf_state.parse_ctime("Fri Dec 18 05:42:45 2026") == 1797572565
    assert dnf_state.parse_ctime("Tue Dec  1 12:13:30 2026") == 1796127210
    assert dnf_state.parse_ctime("Fri Foo 18 05:42:45 2026") is None
    assert dnf_state.parse_ctime("Fri Feb 30 05:42:45 2026") is None
    assert dnf_state.parse_ctime("unknown") is None
    assert dnf_state.parse_ctime(None) is None


def test_parse_systemd_time():
    assert dnf_state.parse_systemd_time("Fri 2026-12-18 05:42:45 UTC") == 1797572565
    assert dnf_state.parse_systemd_time("Fri 2026-12-18 05:42:45 CET") is None
    assert dnf_state.parse_systemd_time("") is None
    assert dnf_state.parse_systemd_time(None) is None


def test_parse_log_time():
    line = "2026-12-18T13:08:41+0000 WARNING x"
    assert dnf_state.parse_log_time(line) == 1797599321
    assert dnf_state.parse_log_time("2026-12-18T14:08:41+0100 x") == 1797599321
    assert dnf_state.parse_log_time("2026-12-18T12:08:41-0100 x") == 1797599321
    assert dnf_state.parse_log_time("  - Curl error") is None


def test_iso():
    assert dnf_state._iso(1797572565) == "2026-12-18T05:42:45Z"
    assert dnf_state._iso(None) is None
    assert dnf_state._iso(0) is None
    assert dnf_state._iso(10**12) is None
    assert dnf_state._iso(10**20) is None


# --- the key (E16) and the name (E13) -----------------------------------------


@pytest.mark.parametrize(
    "url,canonical",
    [
        (
            "https://mirrors.rockylinux.org/mirrorlist?arch=x86_64&repo=BaseOS-9",
            "mirrors.rockylinux.org/mirrorlist?arch=x86_64&repo=BaseOS-9",
        ),
        (
            "https://mirrors.centos.org/metalink?repo=centos-baseos-9-stream&arch=x86_64&protocol=https,http",
            "mirrors.centos.org/metalink?arch=x86_64&repo=centos-baseos-9-stream",
        ),
        (
            "https://user:pw@Repo.Example.COM:8443/el9/x86_64/?token=abc#f",
            "repo.example.com:8443/el9/x86_64",
        ),
        (
            "http://yum.oracle.com:80/repo/OracleLinux/OL9/",
            "yum.oracle.com/repo/OracleLinux/OL9",
        ),
        ("https://[2001:db8::1]:443/repo/", "[2001:db8::1]/repo"),
        ("https://host:notaport/repo", "host/repo"),
        ("file:///srv/repo/", "/srv/repo"),
    ],
)
def test_canonical_source(url, canonical):
    assert dnf_state.canonical_source(url) == canonical


def test_repository_key():
    import hashlib

    expected = hashlib.sha256(b"dnf\0baseos\0mirrors.rockylinux.org/x").hexdigest()
    assert (
        dnf_state.repository_key("baseos", "https://mirrors.rockylinux.org/x/")
        == expected
    )
    # http and https of one source, and a token in its query, are one key.
    assert dnf_state.repository_key(
        "a", "http://h/p?token=1"
    ) == dnf_state.repository_key("a", "https://h/p")
    assert dnf_state.repository_key("a", "https://h/p") != dnf_state.repository_key(
        "b", "https://h/p"
    )


def test_repository_host():
    assert dnf_state.repository_host("https://U@Host.Example:8/x") == "host.example"
    assert dnf_state.repository_host("file:///srv") is None
    assert dnf_state.repository_host(None) is None


@pytest.mark.parametrize("url", ["http://[::1/repo", "https://[foo]/x"])
def test_a_url_urlsplit_refuses_never_ends_the_read(url):
    """A malformed configured or cached URL (a bracketed host that is no
    address): keyed as written, no host, no scheme, never checked, and the
    read goes on."""
    assert dnf_state.canonical_source(url) == url
    assert len(dnf_state.repository_key("r", url)) == 64
    assert dnf_state.repository_host(url) is None
    assert dnf_state._rebuilt(url) == (None, "scheme")
    r = repo("r", baseurls=[url], file="/r.repo")
    config = dnf_state._Config({}, {"r": {}}, {}, True)
    row = dnf_state._repository_row(r, config, {}, None, 0, {})
    assert row["host"] is None and row["scheme"] is None
    assert dnf_state._check_url(r, "/c") == (None, None, "scheme")


@pytest.mark.parametrize(
    "name,sent",
    [
        ("Rocky Linux 9 - BaseOS", "Rocky Linux 9 - BaseOS"),
        ("mirror https://example.invalid/repo", "id"),
        ("ops@example.com mirror", "id"),
        ("what?", "id"),
        ("repo token=abc", "id"),
        ("repo key = value", "id"),
        ("Private (Bearer test-placeholder)", "id"),
        ("Mirror " + "Ab1" * 14, "id"),
        (("ab " * 43)[:127], ("ab " * 43)[:127]),
        (("ab " * 43)[:128], "id"),
        ("", "id"),
        (None, "id"),
    ],
)
def test_repository_name(name, sent):
    assert dnf_state.repository_name(name, "id") == sent


def _labels():
    with open(os.path.join(FIXTURES, "repository_labels.json")) as f:
        return json.load(f)


HOST = "packages.example.test"


def _mark(r):
    return f"({dnf_state.repository_key(r.id, r.source or '')[:8]})"


def test_the_known_ids_are_the_table_s():
    """The server reads a copy of this table, and holds its own list to it."""
    assert sorted(dnf_state.PUBLISHED_IDS) == _labels()["published"]
    for repo_id in _labels()["published"]:
        r = repo(repo_id, name=None, baseurls=["https://repo/el9"])
        assert dnf_state.repository_label(r) == (repo_id, repo_id)


@pytest.mark.parametrize("case", _labels()["identifiers"], ids=lambda c: c["id"])
def test_an_id_is_sent_when_it_is_known_and_never_on_its_look(case):
    r = repo(case["id"], name="Packages", baseurls=[f"https://{HOST}/el9"])
    sent = case["id"] if case["kept"] else _mark(r)
    assert dnf_state.repository_label(r) == (sent, "Packages")
    # Whoever owns its file, and whatever the address it has today.
    r.file, r.baseurls = f"/etc/yum.repos.d/{case['id']}.repo", ["file:///srv"]
    sent = case["id"] if case["kept"] else _mark(r)
    assert dnf_state.repository_label(r) == (sent, "Packages")


@pytest.mark.parametrize(
    "url,repo_id,name,sent",
    [
        # The id and the name each tool was seen to write: dnf 4 (as `dnf` and
        # as `yum`), dnf5 and yum-config-manager.
        (
            f"https://{HOST}/team/el9?a=1",
            f"{HOST}_team_el9_a_1",
            f"created by dnf config-manager from https://{HOST}/team/el9?a=1",
            HOST,
        ),
        (
            "https://repo:8443/team/el9",
            "8443_team_el9",
            "created by yum config-manager from https://repo:8443/team/el9",
            "repo",
        ),
        (
            f"https://{HOST}/team/el9",
            f"{HOST}_team_el9",
            f"{HOST}_team_el9 - Created by dnf5 config-manager",
            HOST,
        ),
        (
            f"https://{HOST}/team/el9",
            f"{HOST}_team_el9",
            f"added from: https://{HOST}/team/el9",
            HOST,
        ),
        # What an escaped sign, an unknown variable or a digest leaves.
        ("https://repo:8081/c++/el9", "8081_c_2B_2B_el9", "", "repo"),
        ("https://repo/$release/os", "repo__24release_os", "", "repo"),
        ("https://repo/team", "team__" + "0f" * 32, "", "repo"),
        ("https://[2001:db8::1]/team", "2001_db8_1_team", "", "2001:db8::1"),
        ("file:///srv/team", "srv_team", "", "file"),
        # Chosen by hand: nothing tells it from the others.
        ("http://mirror/el9", "baseos-mirror", "", "mirror"),
        (
            f"https://{HOST}/el9",
            "mysql-8.4-lts",
            "mysql-8.4-lts - Created by dnf5 config-manager",
            HOST,
        ),
    ],
)
def test_an_unknown_id_is_a_mark_and_the_repository_reads_as_its_host(
    url, repo_id, name, sent
):
    r = repo(repo_id, name=name, baseurls=[url])
    assert dnf_state.repository_label(r) == (_mark(r), sent)
    # The address changed since: neither the id nor its name says the old one.
    r.baseurls = ["https://new"]
    assert dnf_state.repository_label(r) == (_mark(r), "new")


@pytest.mark.parametrize("case", _labels()["names"], ids=lambda c: c["name"])
def test_a_name_a_tool_made_of_an_address_is_replaced(case):
    # Whatever the id: only the name is judged here.
    for repo_id in ("epel", "unknown"):
        r = repo(repo_id, name=case["name"], baseurls=[f"https://{HOST}/el9"])
        other = "epel" if repo_id == "epel" else HOST
        sent = case["name"] if case["kept"] else other
        assert dnf_state.repository_label(r)[1] == sent


@pytest.mark.parametrize(
    "source,host,scheme",
    [
        ("HTTPS://Repo.example.test:8443/el9", "repo.example.test", "https"),
        (
            "https://repo.example.test/results/@group/project/",
            "repo.example.test",
        )
        + ("https",),
        # An address this cannot read names no host.
        ("https://team/x@repo/el9", None, "https"),
        ("https://team:x/el9", None, "https"),
        ("https://team#x@repo/el9", None, "https"),
        ("https://team?x@repo/el9", None, "https"),
        ("https://team/@repo/el9", None, "https"),
        ("https://team%2frepo/el9", None, "https"),
        ("https://repo\\team/el9", None, "https"),
        ("https:/repo/el9", None, "https"),
        ("repo:8443/el9", None, None),
        ("team:repo", None, None),
        ("/srv/el9", None, None),
        ("file:/srv/el9", None, "file"),
        ("http://[::1/repo", None, None),
        ("", None, None),
        (None, None, None),
    ],
)
def test_the_host_and_the_scheme_of_a_source(source, host, scheme):
    assert dnf_state.repository_host(source) == host
    assert dnf_state.repository_scheme(source) == scheme
    r = repo("unknown", name=None, baseurls=[source] if source else [])
    assert dnf_state.repository_label(r)[1] == (host or scheme or _mark(r))


def test_a_known_id_is_cut_as_every_field_is():
    r = repo(f"copr:server:owner:{'x' * 300}", name=None)
    sent = r.id[: apt_state.FIELD_MAX]
    assert dnf_state.repository_label(r) == (sent, sent)


@pytest.mark.parametrize("source", ["metalink", "mirrorlist"])
def test_the_host_of_a_metalink_or_a_mirrorlist(source):
    r = repo("team", name=None, **{source: "https://repo/el9"})
    assert dnf_state.repository_label(r) == (_mark(r), "repo")


@pytest.mark.parametrize("url", ["http://[::1/repo", None])
def test_a_repository_without_host_nor_scheme_reads_as_its_mark(url):
    r = repo("a@b", name=None, baseurls=[url] if url else [])
    assert dnf_state.repository_label(r) == (_mark(r), _mark(r))
    assert re.fullmatch(r"\([0-9a-f]{8}\)", _mark(r))


@pytest.mark.parametrize(
    "repo_id,name,sent",
    [
        # A typed name stays, unless it holds an id that is not sent.
        ("team", "Packages", "Packages"),
        ("team", "Packages of team", "repo"),
        ("epel", "Extra Packages (epel)", "Extra Packages (epel)"),
        # dnf5 signs the name whatever the id, and it says the id of its day.
        ("epel", "epel - Created by dnf5 config-manager", "epel"),
        ("epel", "repo_team - Created by dnf5 config-manager", "epel"),
        ("team", "repo_el9 - Created by dnf5 config-manager", "repo"),
        ("epel", "added from: https://repo/team/el9", "epel"),
        # What was typed without its scheme, which the tools write as it is.
        ("epel", "added from: repo/team/el9", "epel"),
        ("epel", "created by dnf config-manager from repo/team/el9", "epel"),
        ("epel", "created by yum config-manager from repo/team/el9", "epel"),
        (
            "epel",
            "Was created by dnf config-manager from X",
            "Was created by dnf config-manager from X",
        ),
        ("team", "ops@example.test", "repo"),
        ("team", None, "repo"),
    ],
)
def test_a_name_that_holds_an_unknown_id_is_replaced(repo_id, name, sent):
    r = repo(repo_id, name=name, baseurls=["https://repo/el9"])
    assert dnf_state.repository_label(r)[1] == sent


# --- configuration ------------------------------------------------------------


def test_ini(root):
    assert dnf_state._ini("/etc/dnf/dnf.conf") is None
    put(root, "/etc/dnf/dnf.conf", "[main]\nexclude=a* b\nflag\n[main]\nproxy=\n")
    assert dnf_state._ini("/etc/dnf/dnf.conf") == {
        "main": {"exclude": "a* b", "flag": "", "proxy": ""}
    }
    put(root, "/etc/dnf/dnf.conf", "no section\n")
    assert dnf_state._ini("/etc/dnf/dnf.conf") is None


# An option with no value followed by an indented continuation: Python
# 3.10-3.12's RawConfigParser raises AttributeError on it, 3.13 a
# configparser.Error (#451).
CRASHING_INI = "[x]\nfoo\n  bar\n"


def test_ini_reads_a_file_its_parser_crashes_on_as_unparseable(root, monkeypatch):
    """#451: the AttributeError used to escape _ini and end the whole read."""
    put(root, "/etc/x.repo", CRASHING_INI)
    assert dnf_state._ini("/etc/x.repo") is None
    assert (
        dnf_state._subscription({"ID": "rhel"}, "/etc/x.repo")["plugin_enabled"] is None
    )

    class Crash:
        def __init__(self, *args, **kwargs):
            pass

        def read_string(self, text):
            raise AttributeError("'NoneType' object has no attribute 'append'")

    # Whatever the Python, the issue's AttributeError.
    monkeypatch.setattr(dnf_state.configparser, "RawConfigParser", Crash)
    put(root, "/etc/y.repo", "[y]\nbaseurl=https://h/\n")
    assert dnf_state._ini("/etc/y.repo") is None


def test_a_repo_file_the_parser_crashes_on_leaves_the_read_whole(tmp_path):
    """#451 through a recorded read: the file's repositories read with their
    options unknown (excluded null, no certificate assumed), the rest of the
    payload as recorded."""
    expected = load_contract()["scenarios"]["rocky9"]["payload"]
    with replayed("rocky9", tmp_path) as inputs:
        path = os.path.join(str(tmp_path), "etc/yum.repos.d/aa-dup.repo")
        with open(path, "a") as f:
            f.write("foo\n  bar\n")
        payload = dnf_state.collect(
            dnf_state.RepositoryChecks(),
            inputs["version"],
            run_checks=inputs["checks_enabled"],
        )
    assert payload["status"] == "ok"
    assert payload["excluded"] is None
    rows = {r["name"]: r for r in payload["repositories"]}
    recorded = {r["name"]: r for r in expected["repositories"]}
    for name in ("Probe dead repository (first definition)", "Probe never cached"):
        assert rows[name]["client_certificate"] is None
        assert recorded[name]["client_certificate"] is False
    assert {
        k: v
        for k, v in payload.items()
        if k not in ("hash", "excluded", "repositories")
    } == {
        k: v
        for k, v in expected.items()
        if k not in ("hash", "excluded", "repositories")
    }


def test_a_file_over_its_limit_is_unreadable_never_partial(root, monkeypatch):
    """A repository section before the cut and its proxy after it: read in
    part, the proxy would be taken for absent (a direct check)."""
    head = "[repo]\nbaseurl=https://a.example/\n"
    put(root, "/etc/yum.repos.d/r.repo", head + "proxy=http://p:3128/\n")
    monkeypatch.setattr(dnf_state, "CONFIG_MAX_BYTES", len(head))
    assert dnf_state._ini("/etc/yum.repos.d/r.repo") is None
    monkeypatch.setattr(dnf_state, "CONFIG_MAX_BYTES", len(head) + 64)
    assert dnf_state._ini("/etc/yum.repos.d/r.repo")["repo"]["proxy"] == (
        "http://p:3128/"
    )
    # Exactly at the limit is whole.
    put(root, "/etc/x", b"12345")
    assert dnf_state._read_file(os.path.join(str(root), "etc/x"), 5) == b"12345"
    assert dnf_state._read_file(os.path.join(str(root), "etc/x"), 4) is None


def test_small_parsers():
    assert dnf_state._patterns("a*, b  c,") == ["a*", "b", "c"]
    assert dnf_state._patterns(None) == []
    assert dnf_state._flag(" Yes ", False) is True
    assert dnf_state._flag("0", True) is False
    assert dnf_state._flag("maybe", True) is True
    assert dnf_state._flag(None, False) is False
    assert dnf_state._int(" 10800 ") == 10800
    assert dnf_state._int("x") is None
    assert dnf_state._int(None) is None
    assert dnf_state._str("") is None
    assert dnf_state._str(3) is None
    assert dnf_state._number(True) is None
    assert dnf_state._number("1") is None
    assert dnf_state._number(-1) == -1


def test_parse_dump():
    text = (
        "======== Main configuration: ========\n"
        "exclude = expat*,curl*\nproxy_password\nproxy = \n\n"
        '======== "fedora" repository configuration: ========\n'
        "sslclientcert = \nexcludepkgs = x\n"
        "======== Variables: ========\n"
        "arch = x86_64\nreleasever = 45\n"
    )
    dump = dnf_state.parse_dump("stray = 1\n" + text)
    assert dump[""] == {
        "exclude": "expat*,curl*",
        "proxy_password": "",
        "proxy": "",
        "arch": "x86_64",
        "releasever": "45",
    }
    assert dump["fedora"] == {"sslclientcert": "", "excludepkgs": "x"}


def test_config_dnf4(root):
    put(root, "/etc/dnf/dnf.conf", "[main]\nexclude=a*\n")
    put(root, "/etc/yum.repos.d/a.repo", "[r]\nsslclientcert=/x\n[s]\nproxy=_none_\n")
    put(root, "/etc/yum.repos.d/bad.repo", "junk\n")
    put(root, "/etc/dnf/vars/releasever", "8\n")
    put(root, "/etc/dnf/vars/basearch", "\n")
    put(root, "/etc/yum/vars/basearch", "x86_64\n")
    config = dnf_state._config_dnf4(
        {
            "r": "/etc/yum.repos.d/a.repo",
            "s": "/etc/yum.repos.d/a.repo",
            "t": "/etc/yum.repos.d/bad.repo",
            "u": None,
            "v": "/etc/yum.repos.d/a.repo",
        }
    )
    assert config.readable is True
    assert config.main == {"exclude": "a*"}
    assert config.repos == {"r": {"sslclientcert": "/x"}, "s": {"proxy": "_none_"}}
    # /etc/dnf/vars comes after /etc/yum/vars: its empty basearch wins, as
    # in dnf (and _basearch keeps it).
    assert config.variables == {"releasever": "8", "basearch": ""}
    assert config.cache_dir(4) == dnf_state.DNF4_CACHE
    assert dnf_state._config_dnf4({}).readable is True


def test_config_dnf4_takes_its_directories_from_dnf_conf(root):
    # #408: dnf 4 honours cachedir= and varsdir= in dnf.conf's [main], and a
    # variable a later varsdir directory sets overrides an earlier one's.
    put(
        root,
        "/etc/dnf/dnf.conf",
        "[main]\ncachedir=/srv/dnf-cache\nvarsdir=/srv/vars-a, /srv/vars-b\n",
    )
    put(root, "/etc/dnf/vars/releasever", "7\n")
    put(root, "/srv/vars-a/releasever", "8\n")
    put(root, "/srv/vars-b/releasever", "9\n")
    put(root, "/srv/vars-a/basearch", "aarch64\n")
    config = dnf_state._config_dnf4({})
    assert config.cache_dir(4) == "/srv/dnf-cache"
    assert config.variables == {"releasever": "9", "basearch": "aarch64"}
    cache, dirs = dnf_state._watched(4, config.main)
    assert cache == "/srv/dnf-cache"
    assert dirs == tuple(dnf_state.DNF4_REPOSDIRS) + ("/srv/vars-a", "/srv/vars-b")


def test_config_dnf4_reads_a_variable_as_dnf_does(root):
    # Without varsdir=, /etc/yum/vars then /etc/dnf/vars, the later winning;
    # a value is the file's first line without its newline (an empty one
    # included: dnf sets the variable to ''), and a relative cachedir= is
    # not a cache directory the agent can name: none, not the default.
    put(root, "/etc/dnf/dnf.conf", "[main]\ncachedir=cache\n")
    put(root, "/etc/yum/vars/releasever", "8\n")
    put(root, "/etc/dnf/vars/releasever", "9 \nignored\n")
    put(root, "/etc/yum/vars/basearch", "x86_64\n")
    put(root, "/etc/dnf/vars/basearch", "\n")
    config = dnf_state._config_dnf4({})
    assert config.variables == {"releasever": "9 ", "basearch": ""}
    assert config.cache_dir(4) is None
    assert dnf_state._watched(4, config.main) == (
        None,
        tuple(dnf_state.DNF4_REPOSDIRS) + ("/etc/yum/vars", "/etc/dnf/vars"),
    )


@pytest.mark.parametrize(
    "content,value",
    [
        # dnf reads the file in text mode: CR LF and a lone CR end the line.
        (b"9\r\n", "9"),
        (b"9\rmore\n", "9"),
        (b"", ""),
        # The first line counts whatever follows it.
        (b"9\n" + b"x" * 300, "9"),
        (b"y" * 256 + b"\n", "y" * 256),
        # A first line past the limit, or one dnf cannot decode: dnf's value
        # is not known (it skips an undecodable file), the earlier one kept.
        (b"z" * 257, "8"),
        (b"\xff\n", "8"),
        # dnf decodes its whole first chunk before it returns the line: a byte
        # it cannot decode after the line skips the file too.
        (b"9\n\xff", "8"),
        (b"9\n" + b"x" * 8189 + b"\xff", "8"),
        # A byte past the first chunk is never decoded.
        (b"9\n" + b"x" * 8190 + b"\xff", "9"),
        # The first chunk is decoded without the end of the file: a sequence
        # it leaves incomplete waits for a read that never comes once the
        # line is found, so only a line the file ends first raises.
        (b"9\n\xe2\x82", "9"),
        (b"9\xe2\x82", "8"),
        (b"9\n" + b"x" * 8188 + b"\xe2\x82\xac", "9"),
        # A CR ending the decoded text is held back (a LF may follow): the
        # line ends at the next read, the end of the file here.
        (b"9\r", "9"),
        (b"9\r\xe2\x82", "8"),
        (b"9", "9"),
        # A first line that does not end in the first chunk.
        (b"w" * 8192, "8"),
    ],
)
def test_config_dnf4_variable_files(root, content, value):
    put(root, "/etc/yum/vars/releasever", "8\n")
    put(root, "/etc/dnf/vars/releasever", content)
    assert dnf_state._config_dnf4({}).variables["releasever"] == value


@pytest.mark.parametrize(
    "content",
    [
        b"9\n\xe2\x82",
        b"9\xe2\x82",
        b"9\r",
        b"9\r\xe2\x82",
        b"9\r\n\xff",
        b"\xe2\x82\xac\r\n",
        b"9\n\xff",
        b"9\n" + b"x" * 8189 + b"\xff",
        b"9\n" + b"x" * 8190 + b"\xff",
        b"9\n" + b"x" * 8188 + b"\xe2\x82\xac",
        b"",
    ],
)
def test_read_variable_is_python_readline(tmp_path, content):
    # The oracle is the text-mode readline dnf's update_from_etc calls.
    path = tmp_path / "releasever"
    path.write_bytes(content)
    try:
        with open(path, encoding="utf-8") as handle:
            expected = handle.readline().rstrip("\n")
    except UnicodeDecodeError:
        expected = None
    assert dnf_state._read_variable(str(path)) == expected


@pytest.mark.parametrize(
    "header,cache",
    [
        ("cachedir: /srv/yum/x86_64/8\n", "/srv/yum/x86_64/8"),
        ("cachedir: /srv/yum/x86_64/$name\n", None),
        ("cachedir: cache\n", None),
        ("", None),
    ],
)
def test_a_cachedir_with_a_variable_is_the_one_dnf_names(
    root, monkeypatch, header, cache
):
    # #425: dnf substitutes the variables of cachedir= and prints the
    # directory above its listing. A directory that stays unknown gives no
    # mirror list, never the default directory's.
    put(root, "/etc/dnf/dnf.conf", "[main]\ncachedir=/srv/yum/$basearch/$releasever\n")
    url = "https://mirrors.example.com/list"
    digest = hashlib.sha256(url.encode()).hexdigest()[:16]
    for directory, host in (("/var/cache/dnf", "old"), ("/srv/yum/x86_64/8", "new")):
        put(
            root, f"{directory}/a-{digest}/mirrorlist", f"https://{host}.example.com/\n"
        )
    listing = f"{header}Repo-id : a\nRepo-status : enabled\nRepo-mirrors : {url}\n"
    reader = FakeReader({LISTING4: (0, listing, "")})
    snapshots = []
    snapshot = dnf_state._snapshot
    monkeypatch.setattr(
        dnf_state,
        "_snapshot",
        lambda cache, dirs, locks: snapshots.append(cache)
        or snapshot(cache, dirs, locks),
    )
    state = dnf_state._consistent_read(reader, 4, {})
    assert state.config.cache_dir(4) == cache
    # The directory dnf names is watched during the whole read that ships.
    assert snapshots[-2:] == [cache, cache]
    assert reader.calls.count(LISTING4) == (2 if cache else 1)
    found = dnf_state._check_url(state.repos[0], cache)
    if cache:
        assert found == (
            "https://new.example.com/repodata/repomd.xml",
            "repomd",
            None,
        )
    else:
        assert found == (None, None, "no_mirror")


def test_releasever_keeps_an_empty_variable():
    state = types.SimpleNamespace(release=("rocky-release", "x86_64", "9.5"))
    config = dnf_state._Config({}, {}, {"releasever": ""}, True)
    assert dnf_state._releasever(config, state) == ""
    config = dnf_state._Config({}, {}, {}, True)
    assert dnf_state._releasever(config, state) == "9.5"


def test_config_dnf4_unreadable(root):
    config = dnf_state._config_dnf4({})
    assert config.readable is False
    assert config.main == {}


def test_config_dnf5():
    reader = FakeReader(
        {
            " ".join(dnf_state._dnf(5, "--dump-main-config")): (
                0,
                "======== Main configuration: ========\nsystem_cachedir = /c\n",
                "",
            ),
            " ".join(dnf_state._dnf(5, "--dump-repo-config=*")): (
                0,
                '======== "f" repository configuration: ========\nproxy = \n',
                "",
            ),
            " ".join(dnf_state._dnf(5, "--dump-variables")): (
                0,
                "======== Variables: ========\nbasearch = aarch64\n",
                "",
            ),
        }
    )
    config = dnf_state._config_dnf5(reader, dnf_state._main_dnf5(reader))
    assert config.readable is True
    assert config.cache_dir(5) == "/c"
    assert config.repos == {"f": {"proxy": ""}}
    assert config.variables == {"basearch": "aarch64"}
    # The main configuration's dump failing is dnf itself failing.
    main = " ".join(dnf_state._dnf(5, "--dump-main-config"))
    with pytest.raises(dnf_state.DnfStateError) as e:
        dnf_state._main_dnf5(FakeReader({main: (1, "", "error")}))
    assert e.value.reason == "dnf_failed"
    with pytest.raises(dnf_state.DnfStateError) as e:
        dnf_state._main_dnf5(FakeReader({}))
    assert e.value.reason == "command_failed"
    # One naming no absolute system cache: a dnf5 never probed.
    for text in ("", "system_cachedir = c\n"):
        with pytest.raises(dnf_state.DnfUnavailable):
            dnf_state._main_dnf5(
                FakeReader(
                    {main: (0, "======== Main configuration: ========\n" + text, "")}
                )
            )
    # The other two dumps are optional.
    partial = dnf_state._config_dnf5(FakeReader({}), {"system_cachedir": "/c"})
    assert partial.readable is True and partial.repos == {}


# --- the dnf 4 listing (E20) --------------------------------------------------

BLOCKS4 = """DNF version: 4.14.0
cachedir: /var/cache/dnf
Repo-id            : appstream
Repo-name          : Rocky Linux 9 - AppStream
Repo-status        : enabled
Repo-updated       : Fri Dec 18 05:42:45 2026
Repo-mirrors       : https://mirrors.rockylinux.org/mirrorlist?arch=x86_64&repo=AppStream-9
Repo-baseurl       : http://mirrors.rit.edu/rocky/9.9/AppStream/x86_64/os/ (34 more)
Repo-expire        : 21600 second(s) (last: Fri Dec 18 13:02:32 2026)
Repo-filename      : /etc/yum.repos.d/rocky.repo

Repo-id            : stream
Repo-name          : Stream
Repo-status        : enabled
Repo-metalink      : https://mirrors.centos.org/metalink?repo=x&arch=x86_64
  Updated          : Fri Dec 18 05:42:45 2026
Repo-updated       : Fri Dec 18 05:42:45 2026
Repo-expire        : Never (last: Fri Dec 18 13:02:32 2026)
Repo-filename      : /etc/yum.repos.d/s.repo

Repo-id            : off
Repo-name          : Off
Repo-status        : disabled
Repo-baseurl       : https://h/off/
Repo-expire        : 21600 second(s) (last: unknown)

Repo-id            : dead
Repo-name          : Dead
Repo-status        : disabled
Repo-baseurl       : https://h/a/, https://h/b/
Repo-expire        : Instant (last: unknown)
Repo-filename      : /etc/yum.repos.d/zz.repo

Repo-id            : dead
Repo-name          : Dead again
Repo-status        : enabled
"""


def test_parse_dnf4_listing():
    blocks = dnf_state.parse_dnf4_listing(
        BLOCKS4 + "Repo-id : w\nRepo-name : long\n  wrapped\n"
    )
    assert [b["Repo-id"] for b in blocks] == [
        "appstream",
        "stream",
        "off",
        "dead",
        "dead",
        "w",
    ]
    assert (
        blocks[1]["Repo-metalink"]
        == "https://mirrors.centos.org/metalink?repo=x&arch=x86_64"
    )
    assert blocks[-1]["Repo-name"] == "long wrapped"
    # A repeated field keeps its first value; a line after it wraps nothing.
    blocks = dnf_state.parse_dnf4_listing(
        "Repo-id : a\nRepo-name : x\nRepo-name : y\n  z\n"
    )
    assert blocks == [{"Repo-id": "a", "Repo-name": "x"}]


def test_parse_dnf4_stderr():
    text = (
        "Repository dead is listed more than once in the configuration\n"
        "Error: Cache-only enabled but no cache for 'dead'\n"
        "Ignoring repositories: dead, other\n"
        "Last metadata expiration check: 0:00:25 ago on Fri Dec 18 13:09:06 2026.\n"
        "Not root, Subscription Management repositories not updated\n"
        "This system is not registered with an entitlement server.\n"
        "Loaded plugins: builddep\n\n"
    )
    assert dnf_state.parse_dnf4_stderr(text) == ({"dead", "other"}, False)
    assert dnf_state.parse_dnf4_stderr("Something new\n") == (set(), True)


@pytest.mark.parametrize("system", ["rocky8", "rocky9"])
def test_parse_dnf4_stderr_of_a_repository_without_a_name(system):
    """Recorded by probe/DNF.3-warnings (dnf 4.7 and 4.14, as a system user):
    a .repo section without name= is named after its id and still listed,
    so its warning is a known line; the repository it skipped is named."""
    path = os.path.join(FIXTURES, "warnings", system + "_listing.err")
    with open(path) as f:
        text = f.read()
    assert "is missing name in configuration" in text
    assert dnf_state.parse_dnf4_stderr(text) == ({"noname"}, False)


def test_dnf4_urls_and_expire():
    assert dnf_state._dnf4_urls({"Repo-baseurl": "https://a/, https://b/"}) == (
        None,
        None,
        ["https://a/", "https://b/"],
    )
    assert dnf_state._dnf4_urls({"Repo-baseurl": "https://m/ (3 more)"}) == (
        None,
        None,
        [],
    )
    assert dnf_state._dnf4_expire("Never (last: unknown)") == (-1, None)
    assert dnf_state._dnf4_expire("Instant (last: unknown)") == (0, None)
    assert dnf_state._dnf4_expire(
        "21600 second(s) (last: Fri Dec 18 05:42:45 2026)"
    ) == (
        21600,
        1797572565,
    )
    assert dnf_state._dnf4_expire("garbage") == (None, None)
    assert dnf_state._dnf4_expire(None) == (None, None)


def test_read_dnf4_listing():
    stderr = "Error: Cache-only enabled but no cache for 'dead'\n"
    reader = FakeReader({LISTING4: (0, BLOCKS4, stderr)})
    repos, unknown, cache = dnf_state.read_dnf4_listing(reader)
    assert unknown is False and cache == "/var/cache/dnf"
    assert [r.id for r in repos] == ["appstream", "stream", "dead"]
    app, stream, dead = repos
    assert (app.url_kind, app.source) == ("mirrorlist", app.mirrorlist)
    assert app.baseurls == []
    assert (app.date, app.confirmed, app.expire) == (1797572565, 1797598952, 21600)
    assert app.has_metadata and app.loaded
    assert stream.url_kind == "metalink" and stream.expire == -1
    assert dead.url_kind == "baseurl" and dead.source == "https://h/a/"
    assert not dead.has_metadata and not dead.loaded
    assert dead.file == "/etc/yum.repos.d/zz.repo"


def test_read_dnf4_listing_unknown_stderr_loads_nothing():
    repos, unknown, cache = dnf_state.read_dnf4_listing(
        FakeReader({LISTING4: (0, BLOCKS4, "Surprise\n")})
    )
    assert unknown is True and cache == "/var/cache/dnf"
    assert [r.loaded for r in repos] == [False, False, False]
    assert repos[0].has_metadata is True


def test_read_dnf4_listing_failures():
    with pytest.raises(dnf_state.DnfStateError) as e:
        dnf_state.read_dnf4_listing(FakeReader({LISTING4: (1, "", "Error")}))
    assert e.value.reason == "dnf_failed"
    with pytest.raises(dnf_state.DnfStateError) as e:
        dnf_state.read_dnf4_listing(FakeReader({LISTING4: (0, "Repo-id : a\n", "")}))
    assert e.value.reason == "parse_failed"
    # A field before any Repo-id, a block with no id, garbage, or nothing
    # where dnf did not say it has no repository: never an empty inventory.
    for stdout in (
        "Repo-name : x\nRepo-id : a\nRepo-status : enabled\n",
        "Repo-id : \nRepo-status : enabled\n",
        "DNF version: 4.14.0\nsomething else entirely\n",
        "",
    ):
        with pytest.raises(dnf_state.DnfStateError) as e:
            dnf_state.read_dnf4_listing(FakeReader({LISTING4: (0, stdout, "")}))
        assert e.value.reason == "parse_failed"


def test_a_repository_stderr_names_must_be_listed():
    """dnf named a repository it skipped that the listing does not show: a
    listing the agent cannot read, never a shorter inventory."""
    stderr = "Error: Cache-only enabled but no cache for 'ghost'\n"
    with pytest.raises(dnf_state.DnfStateError) as e:
        dnf_state.read_dnf4_listing(
            FakeReader({LISTING4: (0, "Repo-id : a\nRepo-status : enabled\n", stderr)})
        )
    assert e.value.reason == "parse_failed"
    # dnf saying it has no repository (its header lines still printed): a
    # host with no repository at all.
    header = "DNF version: 4.14.0\ncachedir: /var/cache/dnf\n"
    assert dnf_state.read_dnf4_listing(
        FakeReader({LISTING4: (0, header, "No repositories available\n")})
    ) == ([], False, "/var/cache/dnf")


def test_the_cache_directory_is_read_above_the_first_repository():
    # A repository's name can hold any text.
    listing = "DNF version: 4.7.0\nRepo-id : a\ncachedir: /srv/other\n"
    assert dnf_state._listed_cache_dir(listing) is None
    assert dnf_state._listed_cache_dir("DNF version: 4.7.0\n") is None


def test_repo_without_a_source():
    r = repo()
    assert r.url_kind is None and r.source is None


# --- the dnf5 listing ---------------------------------------------------------

ROW5 = {
    "id": "fedora",
    "name": "Fedora 45",
    "is_enabled": True,
    "exclude_pkgs": ["a*", "", 3],
    "timestamp": 1797598945,
    "metadata_expire": 604800,
    "repo_file_path": "/usr/share/dnf5/repos.d/fedora.repo",
    "base_url": [],
    "metalink": "https://mirrors.fedoraproject.org/metalink?repo=fedora-45&arch=x86_64",
    "mirrorlist": "",
    "max_timestamp": 1793218669,
}


def test_read_dnf5_listing():
    dead = dict(
        ROW5,
        id="dead",
        timestamp=-1,
        max_timestamp=0,
        metalink="",
        base_url=["https://h/d/", 3],
        exclude_pkgs=None,
        name=None,
    )
    rows = [ROW5, dead, dict(ROW5, name="dup"), dict(ROW5, id="off", is_enabled=False)]
    repos, unknown = dnf_state.read_dnf5_listing(
        FakeReader({LISTING5: (0, json.dumps(rows), "")})
    )
    assert unknown is False
    assert [r.id for r in repos] == ["fedora", "dead"]
    fedora, d = repos
    assert fedora.url_kind == "metalink" and fedora.excludes == ["a*"]
    assert (fedora.date, fedora.confirmed, fedora.expire) == (
        1793218669,
        1797598945,
        604800,
    )
    assert fedora.has_metadata and fedora.loaded
    assert d.baseurls == ["https://h/d/"] and d.excludes == [] and d.name is None
    assert (d.date, d.confirmed, d.has_metadata, d.loaded) == (None, None, False, False)
    repos, unknown = dnf_state.read_dnf5_listing(
        FakeReader({LISTING5: (0, json.dumps([ROW5]), "Warning\n")})
    )
    assert unknown is True and repos[0].loaded is False


@pytest.mark.parametrize(
    "answer,reason",
    [
        ((1, "", ""), "dnf_failed"),
        ((0, "not json", ""), "parse_failed"),
        ((0, "{}", ""), "parse_failed"),
        ((0, "[1]", ""), "parse_failed"),
        ((0, '[{"id": 1}]', ""), "parse_failed"),
    ],
)
def test_read_dnf5_listing_failures(answer, reason):
    with pytest.raises(dnf_state.DnfStateError) as e:
        dnf_state.read_dnf5_listing(FakeReader({LISTING5: answer}))
    assert e.value.reason == reason


# --- rpm ----------------------------------------------------------------------


def test_parse_rpm_qa():
    text = "kernel-core|x86_64|5.14.0-611.el9|1797528843\nbash|x86_64|5.1-1|1\n\n"
    assert dnf_state.parse_rpm_qa(text) == [
        ("kernel-core", "x86_64", "5.14.0-611.el9", 1797528843),
        ("bash", "x86_64", "5.1-1", 1),
    ]
    assert dnf_state.parse_rpm_qa("a|b|c\n") is None
    assert dnf_state.parse_rpm_qa("a|b|c|x\n") is None
    assert dnf_state.parse_rpm_qa("|b|c|1\n") is None


def test_owner():
    path = "/lib/modules/6.1/vmlinuz"
    reader = FakeReader(
        {owner_argv(path): (0, "kernel|x86_64|1:6.1-2\nother|x|y\n", "")}
    )
    assert dnf_state._owner(reader, path) == ("kernel", "x86_64", "1:6.1-2")
    reader = FakeReader({owner_argv(path): (0, "garbage\n||\n", "")})
    assert dnf_state._owner(reader, path) is None
    assert dnf_state._owner(FakeReader({}), path) is None


def test_release_packages():
    reader = FakeReader(
        {
            name_argv("/a.repo"): (0, "rocky-repos\nother\n", ""),
            name_argv("/b.repo"): (1, "file /b.repo is not owned by any package\n", ""),
        }
    )
    assert dnf_state._release_packages(
        reader, ["/a.repo", "/b.repo", None, "/a.repo"]
    ) == {
        "/a.repo": "rocky-repos",
        "/b.repo": None,
    }


def test_release_packages_of_the_repositories_shown(monkeypatch):
    """Past the repository cap, the owners asked are those of the
    repositories the payload carries (the first by id), never the first
    files by path, which would read null for a shown repository."""
    monkeypatch.setattr(dnf_state, "MAX_REPOSITORIES", 1)
    shown = repo("a", file="/z.repo")
    cut = repo("b", file="/a.repo")
    assert dnf_state._shown([cut, shown]) == [shown]
    monkeypatch.setattr(
        dnf_state, "read_dnf4_listing", lambda r: ([cut, shown], False, None)
    )
    monkeypatch.setattr(dnf_state, "_config_dnf4", lambda files: None)
    monkeypatch.setattr(dnf_state, "_unread_repo_files", lambda config: False)
    monkeypatch.setattr(dnf_state, "_system_release", lambda r: (None,) * 3)
    monkeypatch.setattr(apt_state, "_container", lambda: "docker")
    reader = FakeReader({name_argv("/z.repo"): (0, "z-release\n", "")})
    state = dnf_state._read_once(reader, 4, {}, None)
    assert state.owners == {"/z.repo": "z-release"}
    assert name_argv("/a.repo") not in reader.calls


def test_system_release():
    provides = "rpm -q --provides system-release"
    reader = FakeReader(
        {
            WHATPROVIDES: (0, "system-release|2023.12.20261217\n", ""),
            provides: (
                0,
                "config(system-release) = 2023\nsystem-release(releasever) = 2023.12.20261217\n",
                "",
            ),
        }
    )
    assert dnf_state._system_release(reader) == (
        "system-release",
        "2023.12.20261217",
        "2023.12.20261217",
    )
    reader.answers[provides] = (0, "nothing\n", "")
    assert dnf_state._system_release(reader)[2] is None
    reader = FakeReader(
        {WHATPROVIDES: (1, "no package provides system-release(releasever)\n", "")}
    )
    assert dnf_state._system_release(reader) == (None, None, None)


# --- consistency --------------------------------------------------------------


def test_snapshot_sees_rpm_and_the_cache(root, monkeypatch):
    put(root, "/var/lib/rpm/rpmdb.sqlite", b"x", mtime=10)
    put(root, "/var/cache/dnf/a-0123456789abcdef/repodata/repomd.xml", b"r", mtime=10)
    put(root, "/var/cache/dnf/a-0123456789abcdef/mirrorlist", b"m", mtime=10)
    os.makedirs(os.path.join(str(root), "var/cache/dnf/a-0123456789abcdef/packages"))
    put(root, "/var/cache/dnf/top.solv", b"s", mtime=10)
    first = dnf_state._snapshot("/var/cache/dnf")
    assert first == dnf_state._snapshot("/var/cache/dnf")
    put(root, "/var/cache/dnf/a-0123456789abcdef/repodata/repomd.xml", b"r", mtime=11)
    assert dnf_state._snapshot("/var/cache/dnf") != first
    second = dnf_state._snapshot("/var/cache/dnf")
    put(root, "/var/lib/rpm/rpmdb.sqlite-wal", b"w", mtime=12)
    assert dnf_state._snapshot("/var/cache/dnf") != second
    assert (
        dnf_state._snapshot("/nowhere")[:2] == dnf_state._snapshot("/var/cache/dnf")[:2]
    )
    # dnf.conf, its mode included.
    conf = put(root, dnf_state.DNF4_CONF, b"[main]\n", mtime=10)
    third = dnf_state._snapshot("/var/cache/dnf")
    os.chmod(conf, 0o600)
    assert dnf_state._snapshot("/var/cache/dnf") != third
    monkeypatch.setattr(dnf_state, "SNAPSHOT_MAX_ENTRIES", 1)
    assert len(dnf_state._snapshot("/var/cache/dnf")) == (
        2 * len(dnf_state.RPMDB_PATHS) + 2
    )


def test_snapshot_sees_the_repository_configuration(root, monkeypatch):
    """A .repo file changed during the read, its mode included (a chmod moves
    neither mtime nor size), moves the snapshot: the read is retried."""
    path = put(root, "/etc/yum.repos.d/a.repo", b"[a]\n", mtime=10)
    dirs = ["/etc/yum.repos.d", "/etc/none.d"]
    first = dnf_state._snapshot("/var/cache/dnf", dirs)
    assert ("/etc/none.d", 2) in first
    assert first == dnf_state._snapshot("/var/cache/dnf", dirs)
    os.chmod(path, 0o600)
    second = dnf_state._snapshot("/var/cache/dnf", dirs)
    assert second != first
    put(root, "/etc/yum.repos.d/b.repo", b"[b]\n", mtime=10)
    assert dnf_state._snapshot("/var/cache/dnf", dirs) != second
    # A file gone between the listing and its stat.
    real_stat = dnf_state.apt_state._stat
    monkeypatch.setattr(
        dnf_state.apt_state,
        "_stat",
        lambda p: None if p.endswith("b.repo") else real_stat(p),
    )
    assert ("/etc/yum.repos.d/b.repo", None) in dnf_state._snapshot(
        "/var/cache/dnf", dirs
    )
    monkeypatch.setattr(dnf_state, "SNAPSHOT_MAX_ENTRIES", 1)
    assert len(dnf_state._snapshot("/var/cache/dnf", dirs)) == (
        2 * len(dnf_state.RPMDB_PATHS) + 2
    )


def test_snapshot_sees_the_version_lock(root):
    """p2 outside-voice#3: a lock added during the read (dnf 4's conf, its
    default list or the list it names, dnf5's versionlock.toml) moves the
    snapshot, so step 2 never reads a lock its exclusions did not."""
    assert dnf_state._lock_files() == [
        dnf_state.VERSIONLOCK_CONF,
        dnf_state.VERSIONLOCK_LIST,
        dnf_state.VERSIONLOCK_TOML,
    ]
    before = dnf_state._snapshot("/var/cache/dnf", locks=True)
    for path in (dnf_state.VERSIONLOCK_LIST, dnf_state.VERSIONLOCK_TOML):
        put(root, path, b"x\n", mtime=10)
        after = dnf_state._snapshot("/var/cache/dnf", locks=True)
        assert after != before
        before = after
    put(
        root, dnf_state.VERSIONLOCK_CONF, b"[main]\nlocklist=/etc/lock.list\n", mtime=10
    )
    assert dnf_state._lock_files()[-1] == "/etc/lock.list"
    before = dnf_state._snapshot("/var/cache/dnf", locks=True)
    put(root, "/etc/lock.list", b"held-0:1.0-1.*\n", mtime=10)
    assert dnf_state._snapshot("/var/cache/dnf", locks=True) != before
    # A conf naming the default list adds nothing; an unreadable one names
    # none.
    put(
        root,
        dnf_state.VERSIONLOCK_CONF,
        b"[main]\nlocklist=%s\n" % dnf_state.VERSIONLOCK_LIST.encode(),
        mtime=10,
    )
    assert len(dnf_state._lock_files()) == 3
    # The yum reader's snapshot (the default) leaves them out.
    plain = dnf_state._snapshot("/var/cache/dnf")
    put(root, dnf_state.VERSIONLOCK_LIST, b"y\n", mtime=20)
    assert dnf_state._snapshot("/var/cache/dnf") == plain
    put(root, dnf_state.VERSIONLOCK_CONF, b"\x00not an ini [", mtime=10)
    assert len(dnf_state._lock_files()) == 3


def test_reposdirs():
    assert dnf_state._reposdirs({}, 4) == list(dnf_state.DNF4_REPOSDIRS)
    assert dnf_state._reposdirs({}, 5)[-1] == dnf_state.DNF5_REPOSDIR
    assert dnf_state._reposdirs({"reposdir": " /a, /b c"}, 4) == ["/a", "/b", "c"]


def test_cache_dir_is_the_current_sources(root):
    """dnf names a repository's cache `<id>-<sha256(source)[:16]>` (rocky9's
    BaseOS mirror list gives baseos-522ed8e2b2f761ff, as recorded): the
    mirror list of an older source's directory is never read for the new
    one."""
    rocky = repo(
        "baseos",
        mirrorlist="https://mirrors.rockylinux.org/mirrorlist?arch=x86_64&repo=BaseOS-9",
    )
    assert os.path.basename(dnf_state._repo_cache_dir("/var/cache/dnf", rocky)) == (
        "baseos-522ed8e2b2f761ff"
    )
    a = repo("a", mirrorlist="https://mirrors.example.com/new")
    digest = hashlib.sha256(a.mirrorlist.encode()).hexdigest()[:16]
    assert dnf_state._cached_mirrors("/var/cache/dnf", a) == []
    # The old source's directory, newer, holds a mirror list: never read.
    put(root, "/var/cache/dnf/a-0123456789abcdef/mirrorlist", "https://old/\n", 99)
    assert dnf_state._cached_mirrors("/var/cache/dnf", a) == []
    put(
        root,
        f"/var/cache/dnf/a-{digest}/mirrorlist",
        "# c\n\nhttp://m1/\nhttps://m2/\n",
    )
    assert dnf_state._cached_mirrors("/var/cache/dnf", a) == [
        "http://m1/",
        "https://m2/",
    ]
    # No source, no cache directory.
    assert dnf_state._repo_cache_dir("/var/cache/dnf", repo("b")) is None
    assert dnf_state._cached_mirrors("/var/cache/dnf", repo("b")) == []


# --- rows -----------------------------------------------------------------------


def test_repository_row():
    config = dnf_state._Config({}, {"r": {"sslclientcert": "/etc/pki/x.pem"}}, {}, True)
    r = repo(
        "r",
        name="Red Hat",
        baseurls=["https://cdn.redhat.com/content/dist/rhel9/9/x86_64/baseos/os"],
        file="/etc/yum.repos.d/redhat.repo",
        date=1797572565,
        confirmed=1797598945,
        expire=86400,
        has_metadata=True,
        loaded=True,
    )
    identities = {}
    row = dnf_state._repository_row(
        r,
        config,
        {"/etc/yum.repos.d/redhat.repo": "subscription-manager"},
        "9",
        1797599045,
        identities,
    )
    assert row == {
        "key": dnf_state.repository_key("r", r.source),
        "id": _mark(r),
        "name": "Red Hat",
        "host": "cdn.redhat.com",
        "scheme": "https",
        "url_kind": "baseurl",
        "release_package": "subscription-manager",
        "releasever": "9",
        "has_metadata": True,
        "date": "2026-12-18T05:42:45Z",
        "confirmed_age_s": 100,
        "metadata_expire_s": 86400,
        "client_certificate": True,
        "loaded": True,
        "check": None,
    }
    assert identities == {"repositories": {row["key"]: [1797572565, 1797598945]}}
    # A repository whose file could not be read: unknown, never false.
    unread = dnf_state._repository_row(repo("u"), config, {}, None, 0, {})
    assert unread["client_certificate"] is None
    assert unread["confirmed_age_s"] is None and unread["scheme"] is None
    # A scheme we do not know is not sent.
    odd = repo("u", baseurls=["team://repo/el9"])
    assert dnf_state._repository_row(odd, config, {}, None, 0, {})["scheme"] is None
    # The key keeps the repository's own id: the row the server knows is the same.
    made = repo("repo_el9", name=None, baseurls=["https://repo/el9"])
    row = dnf_state._repository_row(made, config, {}, None, 0, {})
    assert row["key"] == dnf_state.repository_key("repo_el9", "https://repo/el9")
    assert (row["id"], row["name"], row["host"]) == (_mark(made), "repo", "repo")
    assert row["id"][1:-1] == row["key"][:8]
    assert (
        dnf_state._client_certificate(
            dnf_state._Config({}, {"u": {}}, {}, True), repo("u")
        )
        is False
    )
    # [main]'s certificate is inherited; a repository's empty one overrides it.
    main = {"sslclientcert": "/etc/pki/client.pem"}
    assert dnf_state._client_certificate(
        dnf_state._Config(main, {"u": {}}, {}, True), repo("u")
    )
    assert (
        dnf_state._client_certificate(
            dnf_state._Config(main, {"u": {"sslclientcert": ""}}, {}, True), repo("u")
        )
        is False
    )
    # [main] unread: unknown.
    assert (
        dnf_state._client_certificate(
            dnf_state._Config({}, {"u": {}}, {}, False), repo("u")
        )
        is None
    )


# --- excludes and the version lock --------------------------------------------


def test_versionlock_dnf4(root):
    assert dnf_state._versionlock_dnf4() == []
    put(root, dnf_state.VERSIONLOCK_CONF, "[main]\nenabled=0\n")
    assert dnf_state._versionlock_dnf4() == []
    put(root, dnf_state.VERSIONLOCK_CONF, "[main]\nenabled=1\n")
    assert dnf_state._versionlock_dnf4() == []
    put(
        root,
        dnf_state.VERSIONLOCK_LIST,
        "# Added\ncurl-0:7.61.1-34.el8.*\n!vim-minimal-2:8.0.1763-19.el8_6.4.*\n\nodd\n",
    )
    assert dnf_state._versionlock_dnf4() == ["curl", "vim-minimal", "odd"]
    put(root, dnf_state.VERSIONLOCK_CONF, "[main]\nlocklist=/srv/lock.list\n")
    os.makedirs(os.path.join(str(root), "srv/lock.list"))
    assert dnf_state._versionlock_dnf4() is None
    # Its configuration there but unreadable or malformed: unknown, never
    # "no lock".
    put(root, dnf_state.VERSIONLOCK_CONF, "not an ini file\n")
    assert dnf_state._versionlock_dnf4() is None


def test_versionlock_dnf5(root):
    assert dnf_state._versionlock_dnf5() == []
    put(
        root,
        dnf_state.VERSIONLOCK_TOML,
        'version = "1.0"\nname = "top"\n\n[[packages]]\nname = "curl"\ncomment = "x"\n\n'
        '[[packages.conditions]]\nkey = "evr"\n\n[[packages]]  # c\nname = "vim-minimal" # c\n',
    )
    assert dnf_state._versionlock_dnf5() == ["curl", "vim-minimal"]
    os.remove(os.path.join(str(root), dnf_state.VERSIONLOCK_TOML.lstrip("/")))
    os.makedirs(os.path.join(str(root), dnf_state.VERSIONLOCK_TOML.lstrip("/")))
    assert dnf_state._versionlock_dnf5() is None


def test_versionlock_dnf5_names_in_every_spelling(root):
    """TOML literal strings are names too; a name the agent cannot read
    makes the lock list unknown (null), never shorter."""
    put(
        root,
        dnf_state.VERSIONLOCK_TOML,
        "[[packages]]\nname = 'curl'\n\n[[packages]]\nname = \"vim\"\n",
    )
    assert dnf_state._versionlock_dnf5() == ["curl", "vim"]
    put(root, dnf_state.VERSIONLOCK_TOML, '[[packages]]\nname = """curl"""\n')
    assert dnf_state._versionlock_dnf5() is None
    # A `name` outside [[packages]] is not a lock.
    put(root, dnf_state.VERSIONLOCK_TOML, "[other]\nname = 'x'\n")
    assert dnf_state._versionlock_dnf5() == []


@pytest.mark.parametrize(
    "text",
    [
        '[[packages]]\n"name" = "curl"\n',
        "[[packages]]\n'name' = 'curl'\n",
        '[[packages]]\nname.first = "curl"\n',
        '[[packages]]\nname = "c\\u0075rl"\n',
        # An escaped key, which spells `name`.
        '[[packages]]\n"n\\u0061me" = "curl"\n',
        '[[packages]]\nname = "curl" "x"\n',
        'packages = [{name = "curl"}]\n',
        'packages.name = "curl"\n',
        # A quoted or dotted table header (dnf5 writes packages.conditions).
        '[["packages"]]\nname = "curl"\n',
        '[[a.b]]\nname = "curl"\n',
        # A multi-line string, whose lines read as keys.
        'version = """\n[[packages]]\nname = "ghost"\n"""\n',
        "c = '''x'''\n",
    ],
)
def test_versionlock_dnf5_unusual_spellings_are_unknown(root, text):
    """Valid TOML the agent does not read (a quoted or dotted key, an escape,
    packages written as an array): the lock list is unknown, never a shorter
    complete one."""
    put(root, dnf_state.VERSIONLOCK_TOML, text)
    assert dnf_state._versionlock_dnf5() is None


def _lstat_denied(monkeypatch, denied):
    real = dnf_state.os.lstat

    def lstat(path, *args, **kwargs):
        if path.endswith(denied):
            raise PermissionError(13, "denied")
        return real(path, *args, **kwargs)

    monkeypatch.setattr(dnf_state.os, "lstat", lstat)


def test_absent_is_enoent_only(root, monkeypatch):
    path = put(root, "/etc/x")
    assert dnf_state._absent(path) is False
    assert dnf_state._absent(path + ".missing") is True
    _lstat_denied(monkeypatch, "/etc/y")
    assert dnf_state._absent(os.path.join(str(root), "etc/y")) is False


def test_versionlock_behind_a_denied_directory_is_unknown(root, monkeypatch):
    """A lock file the agent cannot even look at (EACCES on a directory
    above it) is not an absent one: unknown, never no lock."""
    _lstat_denied(monkeypatch, dnf_state.VERSIONLOCK_CONF)
    assert dnf_state._versionlock_dnf4() is None
    monkeypatch.undo()
    monkeypatch.setattr(apt_state, "_ROOT", str(root))
    put(root, dnf_state.VERSIONLOCK_CONF, "[main]\nenabled=1\n")
    _lstat_denied(monkeypatch, dnf_state.VERSIONLOCK_LIST)
    assert dnf_state._versionlock_dnf4() is None
    _lstat_denied(monkeypatch, dnf_state.VERSIONLOCK_TOML)
    assert dnf_state._versionlock_dnf5() is None


@pytest.mark.parametrize(
    "pattern",
    ["proxy_password=s3cret", "abcdefghij0123456789abcdefghij0123456789"],
)
def test_excluded_never_sends_a_configuration_line(root, pattern):
    """An indented line after exclude= continues it (dnf.conf, a .repo):
    a pattern holding `=`, or one the log redaction would change, makes the
    list unknown, never sent and never shorter."""
    config = dnf_state._Config({"exclude": "kernel*"}, {"a": {}}, {}, True)
    a = repo("a")
    assert dnf_state._excluded(config, [a], {"a": "ka"}, 4, [])[0] == [
        {"pattern": "kernel*", "kind": "exclude", "key": None}
    ]
    for main, repos in (
        ({"exclude": "kernel*\n" + pattern}, {"a": {}}),
        ({}, {"a": {"excludepkgs": "x " + pattern}}),
    ):
        config = dnf_state._Config(main, repos, {}, True)
        assert dnf_state._excluded(config, [a], {"a": "ka"}, 4, []) == (None, False)
    assert dnf_state._excluded(
        dnf_state._Config({}, {}, {}, True),
        [repo("a", excludes=[pattern])],
        {"a": "ka"},
        5,
        [],
    ) == (None, False)


def test_excluded_reads_an_indented_secret_as_dnf_does(root):
    """The file shape that put a credential in the list: the indented line
    continues exclude=."""
    path = put(
        root,
        "/etc/yum.repos.d/r.repo",
        "[r]\nexclude=kernel*\n  proxy_password=s3cret\n",
    )
    data = dnf_state._ini("/" + os.path.relpath(path, str(root)))
    assert dnf_state._patterns(data["r"]["exclude"]) == [
        "kernel*",
        "proxy_password=s3cret",
    ]


def test_excluded(root, monkeypatch):
    a = repo("a", excludes=["x*"])
    b = repo("b")
    keys = {"a": "ka", "b": "kb"}
    config = dnf_state._Config(
        {"exclude": "expat* curl", "excludepkgs": "curl"},
        {"a": {}, "b": {"exclude": "y*", "excludepkgs": "z"}},
        {},
        True,
    )
    rows, truncated = dnf_state._excluded(config, [a, b], keys, 4, ["curl"])
    assert rows == [
        {"pattern": "curl", "kind": "exclude", "key": None},
        {"pattern": "expat*", "kind": "exclude", "key": None},
        {"pattern": "y*", "kind": "exclude", "key": "kb"},
        {"pattern": "z", "kind": "exclude", "key": "kb"},
        {"pattern": "curl", "kind": "versionlock", "key": None},
    ]
    assert truncated is False
    rows, _ = dnf_state._excluded(config, [a, b], keys, 5, [])
    assert {"pattern": "x*", "kind": "exclude", "key": "ka"} in rows
    assert all(r["key"] != "kb" for r in rows)
    monkeypatch.setattr(dnf_state, "MAX_EXCLUDED", 1)
    rows, truncated = dnf_state._excluded(config, [a, b], keys, 4, ["curl"])
    assert len(rows) == 1 and truncated is True
    assert dnf_state._excluded(config, [a], keys, 4, None) == (None, False)
    unreadable = dnf_state._Config({}, {}, {}, False)
    assert dnf_state._excluded(unreadable, [a], keys, 4, []) == (None, False)
    # dnf 4: a repository whose file could not be read has unknown excludes,
    # so the list is unknown, never shorter. dnf5 reads them from its listing.
    a_unread = dnf_state._Config({}, {"b": {}}, {}, True)
    assert dnf_state._excluded(a_unread, [a, b], keys, 4, []) == (None, False)
    assert dnf_state._excluded(a_unread, [a, b], keys, 5, [])[0] is not None
    assert dnf_state._excluded(
        dnf_state._Config({}, {}, {}, True), [], {}, 4, ["\0"]
    ) == ([], False)


def test_versionlock_reads_the_generation_s_list(root, monkeypatch):
    monkeypatch.setattr(dnf_state, "_versionlock_dnf4", lambda: ["four"])
    monkeypatch.setattr(dnf_state, "_versionlock_dnf5", lambda: ["five"])
    assert dnf_state._versionlock(4) == ["four"]
    assert dnf_state._versionlock(5) == ["five"]


# --- repo_errors (E14) --------------------------------------------------------


def test_read_tail(root):
    path = put(root, "/var/log/dnf.log", b"first\nsecond\nthird\n")
    assert dnf_state._read_tail(path, 100) == ("first\nsecond\nthird\n", True)
    assert dnf_state._read_tail(path, 8) == ("third\n", False)
    assert dnf_state._read_tail(path, 3) == ("", False)
    assert dnf_state._read_tail(os.path.dirname(path), 3) is None
    assert dnf_state._read_tail(path + ".missing", 3) is None


def test_read_tail_read_error(root, monkeypatch):
    path = put(root, "/var/log/dnf.log", b"x\n")

    def fstat(fd):
        raise OSError("io")

    monkeypatch.setattr(dnf_state.os, "fstat", fstat)
    assert dnf_state._read_tail(path, 3) is None


@pytest.mark.parametrize(
    "text,klass",
    [
        ("  - Status code: 404 for https://h/x (IP: 192.0.2.1)", "http_404"),
        ("  - Curl error (6): Couldn't resolve host name for https://h", "dns"),
        ("[librepo] Serious error - Curl code (28): Timeout was reached", "timeout"),
        ("Curl error (7): Couldn't connect to server", "connect"),
        ("Curl error (60): Peer certificate cannot be authenticated", "tls"),
        ("Curl error (35): SSL connect error", "tls"),
        ("Curl error (99): something else", "other"),
        ("Cannot download repomd.xml: All mirrors were tried", None),
    ],
)
def test_failure_class(text, klass):
    assert dnf_state.failure_class(text) == klass


DNF4_LOG = """2026-12-18T10:00:00+0000 INFO --- logging initialized ---
2026-12-18T10:00:01+0000 WARNING Errors during downloading metadata for repository 'dead':
  - Status code: 404 for https://h/dead/repodata/repomd.xml (IP: 192.0.2.1)
2026-12-18T10:00:01+0000 WARNING Error: Failed to download metadata for repo 'dead': Cannot download repomd.xml: All mirrors were tried
2026-12-18T10:00:02+0000 WARNING Errors during downloading metadata for repository 'dns':
  - Curl error (6): Couldn't resolve host name for https://dnf3-probe.invalid/
2026-12-18T10:00:03+0000 INFO unrelated
  - a continuation of nothing
2026-12-18T11:00:00+0000 INFO --- logging initialized ---
2026-12-18T11:00:01+0000 CRITICAL Error: Failed to download metadata for repo 'dead': Status code: 503 for https://h/
2026-12-18T11:00:02+0000 WARNING Errors during downloading metadata for repository 'dns':
  - Curl error (6): Couldn't resolve host name for https://dnf3-probe.invalid/
not a log line
"""


def test_parse_dnf4_log():
    failures, first = dnf_state.parse_log(DNF4_LOG, 4, {})
    assert first == 1797588000
    assert [(e[1], e[2]) for e in failures["dead"]] == [
        (1, "http_404"),
        (1, None),
        (2, "http_503"),
    ]
    assert [(e[1], e[2]) for e in failures["dns"]] == [(1, "dns"), (2, "dns")]


DNF5_LOG = """2026-12-18T10:00:00+0000 [46] INFO --- DNF5 launched with arguments: "dnf5 -y makecache" ---
2026-12-18T10:00:01+0000 [46] INFO [librepo] Error during transfer: Curl error (6): Could not resolve hostname for https://dnf3-probe.invalid/repo/repodata/repomd.xml [Could not resolve host]
2026-12-18T10:00:01+0000 [46] INFO [librepo] Error during transfer: Status code: 404 for https://h/dead/repodata/repomd.xml (IP: 192.0.2.1)
2026-12-18T10:00:01+0000 [46] INFO [librepo] Error during transfer: Curl error (60): SSL peer certificate was not OK for https://elsewhere/x
2026-12-18T10:00:02+0000 [46] WARNING Error loading repo "dns" (skipping due to "skip_if_unavailable=true"):
2026-12-18T10:00:02+0000 [46] WARNING  std::exception
2026-12-18T10:00:02+0000 [46] WARNING Error loading repo "dns" (skipping due to "skip_if_unavailable=true"):
2026-12-18T10:00:02+0000 [46] WARNING Error loading repo "dead" (skipping due to "skip_if_unavailable=true"):
2026-12-18T10:00:02+0000 [46] WARNING Error loading repo "meta" (skipping due to "skip_if_unavailable=true"):
2026-12-18T11:00:00+0000 [52] INFO --- DNF5 launched with arguments: "dnf5 makecache" ---
2026-12-18T11:00:01+0000 [52] INFO [librepo] Error during transfer: Curl error (7): Could not connect to server for https://h/dead/repodata/repomd.xml [x]
2026-12-18T11:00:02+0000 [52] ERROR Command returned error: Failed to download metadata (baseurl: "https://h/dead/") for repository "dead": Usable URL not found
"""


def test_parse_dnf5_log_attributes_transfers_by_url():
    prefixes = {"dns": ["https://dnf3-probe.invalid/repo/"], "dead": ["https://h/dead"]}
    failures, first = dnf_state.parse_log(DNF5_LOG, 5, prefixes)
    assert first == 1797588000
    assert [(e[1], e[2]) for e in failures["dns"]] == [(1, "dns"), (1, "dns")]
    assert [(e[1], e[2]) for e in failures["dead"]] == [(1, "http_404"), (2, "connect")]
    assert [(e[1], e[2]) for e in failures["meta"]] == [(1, None)]


def test_parse_dnf5_log_keeps_interleaved_processes_apart():
    """Two dnf5 processes logging at once: each keeps its own refresh and
    transfer errors (the PID on every line), so two failed refreshes count
    as two, each with its own class. A process whose start was before what
    was read is a refresh of its own too."""
    log = (
        '2026-12-18T10:00:00+0000 [7] INFO --- DNF5 launched with arguments: "a" ---\n'
        '2026-12-18T10:00:00+0000 [8] INFO --- DNF5 launched with arguments: "b" ---\n'
        "2026-12-18T10:00:01+0000 [7] INFO [librepo] Error during transfer: "
        "Status code: 404 for https://h/dead/repodata/repomd.xml\n"
        "2026-12-18T10:00:01+0000 [8] INFO [librepo] Error during transfer: "
        "Curl error (7): Could not connect to server for https://h/dead/x\n"
        '2026-12-18T10:00:02+0000 [7] WARNING Error loading repo "dead" (skipping due to "x"):\n'
        '2026-12-18T10:00:02+0000 [8] WARNING Error loading repo "dead" (skipping due to "x"):\n'
        '2026-12-18T10:00:03+0000 [9] WARNING Error loading repo "dead" (skipping due to "x"):\n'
    )
    failures, _ = dnf_state.parse_log(log, 5, {"dead": ["https://h/dead"]})
    assert [(e[1], e[2]) for e in failures["dead"]] == [
        (1, "http_404"),
        (2, "connect"),
        (3, None),
    ]


def test_attributed():
    transfers = [("https://h/a/x", "dns"), ("https://h/ab", "tls")]
    assert dnf_state._attributed(transfers, ["https://h/a/"]) == "dns"
    assert dnf_state._attributed(transfers, ["https://h/ab"]) == "tls"
    assert dnf_state._attributed(transfers, None) is None


def test_fold_repo_errors(monkeypatch):
    now = 1797610000
    failures = {
        "dead": [
            [1797602401, 1, "http_404"],
            [1797606001, 2, None],
            [1797606001, 2, None],
        ],
        "fixed": [[1797602401, 1, "dns"]],
        "old": [[now - dnf_state.LOG_WINDOW - 1, 1, "dns"]],
        # dnf 4 logs a refresh's class on one of its lines, not the last.
        "fresh": [[1797606001, 2, "timeout"], [1797606001, 2, None]],
        "unknown": [[1797606001, 2, None]],
    }
    repos = [
        repo("dead"),
        repo("fixed", confirmed=1797605000),
        repo("old"),
        repo("fresh", confirmed=1797603000),
        repo("unknown", confirmed=1797600000),
        repo("quiet"),
    ]
    keys = {r.id: "k-" + r.id for r in repos}
    identities = {}
    rows, truncated = dnf_state.fold_repo_errors(
        failures, 1797602400, repos, keys, now, identities
    )
    assert rows == [
        {
            # The class of its last refresh, which named none: never the
            # older refresh's http_404 (the contract's last-failure rule).
            "key": "k-dead",
            "class": "other",
            "last_failure_age_s": now - 1797606001,
            "run_since_age_s": now - 1797602401,
            "run_complete": False,
            "refreshes": 2,
        },
        {
            "key": "k-fresh",
            "class": "timeout",
            "last_failure_age_s": now - 1797606001,
            "run_since_age_s": now - 1797606001,
            "run_complete": True,
            "refreshes": 1,
        },
        {
            "key": "k-unknown",
            "class": "other",
            "last_failure_age_s": now - 1797606001,
            "run_since_age_s": now - 1797606001,
            "run_complete": False,
            "refreshes": 1,
        },
    ]
    assert identities["repo_errors"]["k-dead"] == [1797602401, 1797606001]
    assert truncated is False
    monkeypatch.setattr(dnf_state, "MAX_REPO_ERRORS", 1)
    rows, truncated = dnf_state.fold_repo_errors(failures, None, repos, keys, now, {})
    assert len(rows) == 1 and truncated is True


def test_repo_errors_reads_the_log(root):
    r = repo("dead", baseurls=["https://h/dead/"])
    assert dnf_state._repo_errors(
        4, [r], {"dead": "k"}, "/var/cache/dnf", 1797610000, {}
    ) == (
        None,
        False,
    )
    put(root, dnf_state.DNF4_LOG, DNF4_LOG)
    rows, _ = dnf_state._repo_errors(
        4, [r], {"dead": "k"}, "/var/cache/dnf", 1797610000, {}
    )
    assert rows[0]["class"] == "http_503"
    put(root, dnf_state.DNF5_LOG, DNF5_LOG)
    rows, _ = dnf_state._repo_errors(
        5, [r], {"dead": "k"}, "/var/cache/dnf", 1797610000, {}
    )
    assert rows[0]["class"] == "connect"


@pytest.mark.parametrize(
    "version,files,path",
    [
        (4, {}, "/var/log/dnf.log"),
        (4, {"/etc/dnf/dnf.conf": "/srv/log"}, "/srv/log/dnf.log"),
        # dnf 4 reads no drop-in.
        (4, {"/etc/dnf/libdnf5.conf.d/a.conf": "/srv/log"}, "/var/log/dnf.log"),
        (4, {"/etc/dnf/dnf.conf": "log"}, None),
        (4, {"/etc/dnf/dnf.conf": "/srv/$releasever"}, None),
        (5, {}, "/var/log/dnf5.log"),
        (5, {"/usr/share/dnf5/libdnf.conf.d/a.conf": "/a"}, "/a/dnf5.log"),
        # By name whatever the directory, only *.conf, dnf.conf last.
        (
            5,
            {
                "/usr/share/dnf5/libdnf.conf.d/20.conf": "/b",
                "/etc/dnf/libdnf5.conf.d/10.conf": "/a",
                "/etc/dnf/libdnf5.conf.d/30.conf.old": "/c",
            },
            "/b/dnf5.log",
        ),
        (
            5,
            {
                "/usr/share/dnf5/libdnf.conf.d/10.conf": "/b",
                "/etc/dnf/libdnf5.conf.d/10.conf": "/a",
            },
            "/a/dnf5.log",
        ),
        (
            5,
            {
                "/etc/dnf/libdnf5.conf.d/10.conf": "/a",
                "/etc/dnf/dnf.conf": "/srv/log",
            },
            "/srv/log/dnf5.log",
        ),
    ],
)
def test_the_log_is_read_where_dnf_writes_it(root, version, files, path):
    # #418: a stale log is left at the default place.
    r = repo("dead", baseurls=["https://h/dead/"])
    text = DNF5_LOG if version == 5 else DNF4_LOG
    put(root, f"/var/log/dnf{5 if version == 5 else ''}.log", "")
    for name, logdir in files.items():
        put(root, name, f"[main]\nlogdir={logdir}\n")
    if path is not None:
        put(root, path, text)
    rows, truncated = dnf_state._repo_errors(
        version, [r], {"dead": "k"}, "/var/cache/dnf", 1797610000, {}
    )
    assert truncated is False
    assert rows is None if path is None else rows[0]["key"] == "k"


def test_a_log_that_cannot_be_read_gives_no_repo_errors(root):
    # Never the default place's: /srv/log is no directory here.
    put(root, "/etc/dnf/dnf.conf", "[main]\nlogdir=/srv/log\n")
    put(root, "/srv/log")
    put(root, "/var/log/dnf.log", DNF4_LOG)
    assert dnf_state._repo_errors(
        4, [repo("dead")], {"dead": "k"}, "/var/cache/dnf", 1797610000, {}
    ) == (None, False)


def test_url_prefixes(root):
    r = repo("r", metalink="https://ml/", baseurls=["https://b/"])
    name = os.path.basename(dnf_state._repo_cache_dir("/var/cache/dnf", r))
    put(root, f"/var/cache/dnf/{name}/mirrorlist", "https://m/\n")
    assert dnf_state._url_prefixes(r, "/var/cache/dnf") == [
        "https://ml/",
        "https://b/",
        "https://m/",
    ]


# --- the reboot (E2, E25) -----------------------------------------------------


def test_show():
    assert dnf_state._show("A=1\nB = x=y\nno\n") == {"A": "1", "B": "x=y"}
    assert dnf_state._show(None) == {}


def test_boot_time(root):
    reader = FakeReader(
        {BOOT: (0, "UnitsLoadStartTimestamp=Fri 2026-12-18 05:42:45 UTC\n", "")}
    )
    assert dnf_state._boot_time(reader) == 1797572565
    reader = FakeReader({BOOT: (0, "UnitsLoadStartTimestamp=\n", "")})
    assert dnf_state._boot_time(reader) is None
    put(root, "/proc/stat", "cpu 1\nbtime 1797528813\nbtime x\n")
    assert dnf_state._boot_time(reader) == 1797528813
    os.makedirs(os.path.join(str(root), "proc/1"))
    os.utime(os.path.join(str(root), "proc/1"), (1797528900, 1797528900))
    assert dnf_state._boot_time(FakeReader({})) == 1797528900


def test_core_names(root):
    assert dnf_state._core_names() == set(dnf_state.CORE_PACKAGES)
    put(root, dnf_state.NEEDS_RESTARTING_DIR + "/a.conf", "# c\nopenssl-libs\n\n")
    put(root, dnf_state.NEEDS_RESTARTING_DIR + "/b.txt", "ignored\n")
    assert dnf_state._core_names() == set(dnf_state.CORE_PACKAGES) | {"openssl-libs"}
    # A file there that cannot be read: the list is unknown.
    os.makedirs(
        os.path.join(str(root), dnf_state.NEEDS_RESTARTING_DIR.lstrip("/"), "c.conf")
    )
    assert dnf_state._core_names() is None


def test_core_names_unlistable_directory(root, monkeypatch):
    def listdir(path):
        raise PermissionError(13, "denied")

    monkeypatch.setattr(dnf_state.os, "listdir", listdir)
    assert dnf_state._core_names() is None
    state = dnf_state._State()
    state.packages = PACKAGES
    assert dnf_state._reboot(state, 1797528000, 1797529000, {}) == (None, False)


PACKAGES = [
    ("kernel-core", "x86_64", "5.14.0-741.22.1.el9_9", 1797528000),
    ("kernel-core", "x86_64", "5.14.0-741.36.1.el9_9", 1797528843),
    ("kernel-core", "aarch64", "5.14.0-1", 1797528843),
    ("kernel", "x86_64", "5.14.0-741.36.1.el9_9", 1797528843),
    ("glibc", "x86_64", "2.34-290.el9_9", 1797528839),
    ("glibc", "i686", "2.34-290.el9_9", 1797528839),
    ("bash", "x86_64", "5.1-1", 1797528850),
]


def test_kernel(monkeypatch):
    monkeypatch.setattr(
        apt_state, "_running_release", lambda: "5.14.0-741.22.1.el9_9.x86_64"
    )
    path = "/lib/modules/5.14.0-741.22.1.el9_9.x86_64/vmlinuz"
    reader = FakeReader(
        {owner_argv(path): (0, "kernel-core|x86_64|5.14.0-741.22.1.el9_9\n", "")}
    )
    owner = dnf_state._owner(reader, path)
    release = "5.14.0-741.22.1.el9_9.x86_64"
    assert dnf_state._kernel(release, owner, PACKAGES) == {
        "release": "5.14.0-741.22.1.el9_9.x86_64",
        "owner": {
            "name": "kernel-core",
            "arch": "x86_64",
            "evr": "5.14.0-741.22.1.el9_9",
        },
        "installed": ["5.14.0-741.22.1.el9_9", "5.14.0-741.36.1.el9_9"],
        "installed_truncated": False,
    }
    monkeypatch.setattr(dnf_state, "MAX_KERNELS", 1)
    assert dnf_state._kernel(release, owner, PACKAGES)["installed_truncated"] is True
    # A custom kernel: no owner, nothing installed of it.
    assert dnf_state._kernel(release, None, PACKAGES)["owner"] is None
    assert dnf_state._kernel(release, owner, None)["installed"] == []


def test_the_kernel_owner_is_read_between_the_snapshots(monkeypatch):
    """E25's owner query runs in _read_once, inside the consistent read, so
    a kernel installed meanwhile retries the read instead of pairing an old
    package list with a new owner; never in a container."""
    monkeypatch.setattr(apt_state, "_running_release", lambda: "6.1")
    monkeypatch.setattr(
        dnf_state, "read_dnf4_listing", lambda reader: ([], False, None)
    )
    monkeypatch.setattr(dnf_state, "_config_dnf4", lambda files: None)
    monkeypatch.setattr(dnf_state, "_unread_repo_files", lambda config: False)
    monkeypatch.setattr(dnf_state, "_system_release", lambda reader: (None,) * 3)
    path = "/lib/modules/6.1/vmlinuz"
    reader = FakeReader({owner_argv(path): (0, "kernel|x86_64|1:6.1\n", "")})
    monkeypatch.setattr(apt_state, "_container", lambda: None)
    state = dnf_state._read_once(reader, 4, {}, None)
    assert state.kernel_owner == ("kernel", "x86_64", "1:6.1")
    assert state.kernel_release == "6.1" and state.container is None
    assert owner_argv(path) in reader.calls
    monkeypatch.setattr(apt_state, "_container", lambda: "docker")
    reader.calls.clear()
    state = dnf_state._read_once(reader, 4, {}, None)
    assert state.kernel_owner is None and state.container == "docker"
    assert owner_argv(path) not in reader.calls


def state_of(packages, container=None):
    state = dnf_state._State()
    state.packages = packages
    state.container = container
    return state


def test_reboot(monkeypatch):
    monkeypatch.setattr(dnf_state, "_kernel", lambda release, owner, packages: {"k": 1})
    identities = {}
    boot = 1797528813
    reboot, truncated = dnf_state._reboot(
        state_of(PACKAGES), boot, 1797529813, identities
    )
    assert reboot == {
        "required": True,
        "since_age_s": 1797529813 - 1797528839,
        "pkgs": ["glibc", "kernel"],
        "container": None,
        "kernel": {"k": 1},
    }
    assert truncated is False
    assert identities == {"boot_time": 1797528813, "reboot_since": 1797528839}
    monkeypatch.setattr(dnf_state, "MAX_REBOOT_PKGS", 1)
    assert dnf_state._reboot(state_of(PACKAGES), boot, 0, {})[1] is True
    reboot, _ = dnf_state._reboot(state_of(PACKAGES[:1], "docker"), boot, 0, {})
    assert reboot["required"] is False and reboot["since_age_s"] is None
    assert reboot["kernel"] is None and reboot["container"] == "docker"
    assert dnf_state._reboot(state_of(None), boot, 0, {}) == (None, False)
    # An empty rpm listing is no evidence that nothing was installed after
    # the boot: unknown, never "no reboot needed".
    assert dnf_state._reboot(state_of([]), boot, 0, {}) == (None, False)
    assert dnf_state._reboot(state_of(PACKAGES), None, 0, {}) == (None, False)


# --- periodic (E39) -----------------------------------------------------------

TIMER_SHOWN = "UnitFileState=enabled\nLastTriggerUSec=Fri 2026-12-18 05:42:45 UTC\n"
SERVICE_SHOWN = (
    "Result=exit-code\nExecMainStatus=1\n"
    "ExecMainExitTimestamp=Fri 2026-12-18 05:42:50 UTC\n"
)
NO_UNIT = "UnitFileState=\nLastTriggerUSec=n/a\n"


def _argv(argv):
    return " ".join(argv)


def test_periodic():
    reader = FakeReader({TIMER: (0, TIMER_SHOWN, ""), SERVICE: (0, SERVICE_SHOWN, "")})
    units = dnf_state._periodic_units(reader, 4)
    identities = {}
    config = dnf_state._Config({"metadata_timer_sync": "3600"}, {}, {}, True)
    assert dnf_state._periodic(units, config, 1797572000, 1797572665, identities) == {
        "timer_unit_file_state": "enabled",
        "timer_last_trigger_age_s": 100,
        "service_result": "exit-code",
        "service_exit_status": 1,
        "service_exit_age_s": 95,
        "metadata_timer_sync_s": 3600,
        "boot_age_s": 665,
    }
    assert identities == {"timer_last_trigger": 1797572565, "service_exit": 1797572570}
    empty_service = ({"UnitFileState": "static"}, {})
    assert dnf_state._periodic(
        empty_service, dnf_state._Config({}, {}, {}, True), None, 0, {}
    ) == {
        "timer_unit_file_state": "static",
        "timer_last_trigger_age_s": None,
        "service_result": None,
        "service_exit_status": None,
        "service_exit_age_s": None,
        "metadata_timer_sync_s": 10800,
        "boot_age_s": None,
    }
    bad = dnf_state._Config({"metadata_timer_sync": "x"}, {}, {}, True)
    assert (
        dnf_state._periodic(empty_service, bad, None, 0, {})["metadata_timer_sync_s"]
        is None
    )
    assert dnf_state._periodic(None, bad, None, 0, {}) is None


def test_periodic_units_unknown_never_disabled():
    """No systemd (a container), no service answer, or no such timer at all:
    unknown (None), never a block reading the timer disabled."""
    assert dnf_state._periodic_units(FakeReader({}), 4) is None
    assert (
        dnf_state._periodic_units(FakeReader({TIMER: (0, TIMER_SHOWN, "")}), 4) is None
    )
    reader = FakeReader({TIMER: (0, NO_UNIT, ""), SERVICE: (0, SERVICE_SHOWN, "")})
    assert dnf_state._periodic_units(reader, 4) is None


def test_periodic_units_dnf5_asks_its_own_timer_first():
    dnf5_timer = _argv(dnf_state._timer_argv("dnf5-makecache"))
    dnf5_service = _argv(dnf_state._service_argv("dnf5-makecache"))
    reader = FakeReader(
        {
            dnf5_timer: (0, TIMER_SHOWN, ""),
            dnf5_service: (0, SERVICE_SHOWN, ""),
            TIMER: (0, NO_UNIT, ""),
        }
    )
    timer, service = dnf_state._periodic_units(reader, 5)
    assert timer["UnitFileState"] == "enabled" and service["Result"] == "exit-code"
    # dnf5 without its own timer: the dnf 4 name.
    reader = FakeReader(
        {
            dnf5_timer: (0, NO_UNIT, ""),
            dnf5_service: (0, SERVICE_SHOWN, ""),
            TIMER: (0, TIMER_SHOWN, ""),
            SERVICE: (0, SERVICE_SHOWN, ""),
        }
    )
    assert dnf_state._periodic_units(reader, 5)[0]["UnitFileState"] == "enabled"
    # Neither: unknown.
    reader = FakeReader(
        {
            dnf5_timer: (0, NO_UNIT, ""),
            dnf5_service: (0, SERVICE_SHOWN, ""),
            TIMER: (0, NO_UNIT, ""),
            SERVICE: (0, SERVICE_SHOWN, ""),
        }
    )
    assert dnf_state._periodic_units(reader, 5) is None


# --- subscription, release, the system ----------------------------------------


def test_subscription(root, monkeypatch):
    assert dnf_state._subscription({"ID": "rocky"}) is dnf_state._ABSENT
    assert dnf_state._subscription({"ID": "rhel"}) == {
        "manager_installed": False,
        "consumer_certificate": "absent",
        "plugin_enabled": None,
    }
    put(root, dnf_state.SUBSCRIPTION_MANAGER)
    put(root, dnf_state.CONSUMER_CERT, "x")
    put(root, dnf_state.SUBMAN_PLUGIN_CONF, "[main]\nenabled=1\n")
    assert dnf_state._subscription({"ID": "rhel"}) == {
        "manager_installed": True,
        "consumer_certificate": "present",
        "plugin_enabled": True,
    }
    real_stat = os.stat

    def stat(path, *args, **kwargs):
        if path.endswith("cert.pem"):
            raise PermissionError(13, "denied")
        return real_stat(path, *args, **kwargs)

    monkeypatch.setattr(dnf_state.os, "stat", stat)
    assert dnf_state._subscription({"ID": "rhel"})["consumer_certificate"] == "unknown"


def test_subscription_plugin_without_enabled_is_on_for_dnf(root):
    """dnf's rule, unchanged by yum's: dnf loads a plugin whose
    configuration sets no `enabled`, and a missing one is unknown."""
    put(root, dnf_state.SUBMAN_PLUGIN_CONF, "[main]\n")
    assert dnf_state._subscription({"ID": "rhel"})["plugin_enabled"] is True


def test_basearch(monkeypatch):
    config = dnf_state._Config({}, {}, {"basearch": "aarch64"}, True)
    assert dnf_state._basearch(config, 5) == "aarch64"
    empty = dnf_state._Config({}, {}, {}, True)
    monkeypatch.setattr(dnf_state, "_machine", lambda: "x86_64")
    assert dnf_state._basearch(empty, 4) == "x86_64"
    monkeypatch.setattr(dnf_state, "_machine", lambda: "i686")
    assert dnf_state._basearch(empty, 4) is None
    # An empty variable is dnf's value, never the machine's: shipped null,
    # as every empty string.
    blank = dnf_state._Config({}, {}, {"basearch": ""}, True)
    assert dnf_state._basearch(blank, 4) is None


def test_machine():
    assert dnf_state._machine() == os.uname().machine


def test_now_and_absurd_dates(monkeypatch):
    assert abs(dnf_state._now() - time.time()) < 5

    class Broken:
        @staticmethod
        def fromtimestamp(epoch, tz):
            raise OverflowError()

    monkeypatch.setattr(dnf_state, "datetime", Broken)
    assert dnf_state._iso(1) is None


# --- repository checks (E3, E11, E32) -----------------------------------------

METALINK = """<?xml version="1.0" encoding="utf-8"?>
<metalink version="3.0" xmlns="http://www.metalinker.org/" xmlns:mm0="http://fedorahosted.org/mirrormanager">
 <files>
  <file name="repomd.xml">
   <mm0:timestamp>1797572565</mm0:timestamp>
   <size>4545</size>
   <mm0:alternates>
    <mm0:alternate>
     <mm0:timestamp>1797500000</mm0:timestamp>
    </mm0:alternate>
    <mm0:alternate>
     <mm0:timestamp>1797400000</mm0:timestamp>
    </mm0:alternate>
   </mm0:alternates>
  </file>
 </files>
</metalink>
"""

REPOMD = """<repomd><revision>1</revision>
<data type="primary"><timestamp>1797572000</timestamp></data>
<data type="filelists"><timestamp>1797572565</timestamp></data></repomd>"""


def test_parse_metalink():
    assert dnf_state.parse_metalink(METALINK) == (1797572565, [1797500000, 1797400000])
    head, _, rest = METALINK.partition("   <mm0:alternates>")
    plain = head + "  </file>" + rest.partition("  </file>")[2]
    assert dnf_state.parse_metalink(plain) == (1797572565, [])
    assert dnf_state.parse_metalink("<metalink/>") == (None, [])
    assert dnf_state.parse_metalink('<file name="repomd.xml"></file>') == (None, [])


def test_parse_metalink_is_linear_on_unclosed_alternates():
    """A body of unclosed <alternates> tags (64 KB, the read's cap) is read
    in linear time: the lazy pattern rescanned to the end from each one."""
    body = '<file name="repomd.xml">' + "<alternates>x" * 5000 + "</file>"
    started = time.monotonic()
    assert dnf_state.parse_metalink(body) == (None, [])
    assert time.monotonic() - started < 0.5


def test_parse_repomd():
    assert dnf_state.parse_repomd(REPOMD) == 1797572565
    assert dnf_state.parse_repomd("<repomd/>") is None


def test_read_whole():
    """A body cut before what the check reads (the fetch stops at 64 KB or
    its deadline) is never read as an answer."""
    assert dnf_state.read_whole("repomd", REPOMD)
    assert dnf_state.read_whole("repomd", '<repomd xmlns="x"/>')
    assert not dnf_state.read_whole("repomd", REPOMD[:-12])
    assert dnf_state.read_whole("metalink", METALINK)
    assert dnf_state.read_whole("metalink", "<metalink/>")
    # No repomd.xml entry in a body cut before its end: it may be to come.
    assert not dnf_state.read_whole("metalink", METALINK[:160], whole=False)
    assert not dnf_state.read_whole("metalink", METALINK[:177], whole=False)
    assert dnf_state.read_whole("metalink", "<metalink/>", whole=True)
    # Cut inside the alternates: the first alternate would read as current.
    cut = METALINK.partition("<mm0:timestamp>1797400000")[0]
    assert not dnf_state.read_whole("metalink", cut.replace("1797572565", "", 1))
    assert not dnf_state.read_whole("metalink", cut)
    assert dnf_state.read_whole(
        "metalink", METALINK.partition("  </file>")[0] + "<resources>"
    )


@pytest.mark.parametrize(
    "url,rebuilt",
    [
        ("file:///srv/repo", (None, "file")),
        ("https://u:p@h/x", (None, "userinfo")),
        ("http://h/x", (None, "plain_http")),
        ("ftp://h/x", (None, "scheme")),
        ("https:///x", (None, "scheme")),
        ("https://h/x?token=1", (None, "query")),
        ("https://h/x#f", ("https://h/x", None)),
        (
            "https://mirrors.centos.org/metalink?repo=r&arch=x86_64&protocol=https,http&countme=1",
            ("https://mirrors.centos.org/metalink?arch=x86_64&repo=r", None),
        ),
    ],
)
def test_rebuilt(url, rebuilt):
    assert dnf_state._rebuilt(url) == rebuilt


def test_check_url(root):
    assert dnf_state._check_url(repo(metalink="https://h/m"), "/c") == (
        "https://h/m",
        "metalink",
        None,
    )
    assert dnf_state._check_url(
        repo(baseurls=["http://h/a/", "https://h/b/"]), "/c"
    ) == (
        "https://h/b/repodata/repomd.xml",
        "repomd",
        None,
    )
    assert dnf_state._check_url(repo(baseurls=["http://h/a/", "file:///b"]), "/c") == (
        None,
        None,
        "plain_http",
    )
    assert dnf_state._check_url(repo(baseurls=[]), "/c") == (None, None, "no_url")
    mirrored = repo("m", mirrorlist="https://h/ml")
    assert dnf_state._check_url(mirrored, "/c") == (None, None, "no_mirror")
    name = os.path.basename(dnf_state._repo_cache_dir("/c", mirrored))
    put(root, f"/c/{name}/mirrorlist", "https://mirror/el9/\n")
    assert dnf_state._check_url(mirrored, "/c") == (
        "https://mirror/el9/repodata/repomd.xml",
        "repomd",
        None,
    )


@pytest.mark.parametrize(
    "main,repo_options,expected",
    [
        ({}, {}, (None, None)),
        ({"proxy": "http://p:3128"}, None, ("http://p:3128", None)),
        ({"proxy": "http://p:3128"}, {"proxy": ""}, (None, None)),
        ({"proxy": "http://p:3128"}, {"proxy": "_none_"}, (None, None)),
        ({}, {"proxy": "https://q:8443"}, ("https://q:8443", None)),
        (
            {"proxy": "http://p", "proxy_username": "u"},
            None,
            (None, "proxy_credentials"),
        ),
        ({}, {"proxy": "http://p", "proxy_username": " "}, ("http://p", None)),
        ({}, {"proxy": "http://u:pw@p"}, (None, "proxy_credentials")),
        ({}, {"proxy": "socks5://p"}, (None, "proxy_scheme")),
        ({}, {"proxy": "http://p:port"}, (None, "proxy_scheme")),
        ({}, {"proxy": "p:3128"}, (None, "proxy_scheme")),
    ],
)
def test_proxy(main, repo_options, expected):
    repos = {} if repo_options is None else {"r": repo_options}
    config = dnf_state._Config(main, repos, {}, True)
    assert dnf_state._proxy(config, repo("r")) == expected


def test_verify(root, monkeypatch):
    import certifi

    config = dnf_state._Config({}, {"r": {"sslcacert": "/etc/pki/r.pem"}}, {}, True)
    monkeypatch.setattr(
        dnf_state, "SYSTEM_CA_BUNDLES", ("/etc/pki/tls/certs/ca-bundle.crt",)
    )
    assert dnf_state._verify(config, repo("r")) == certifi.where()
    system = put(root, "/etc/pki/tls/certs/ca-bundle.crt", "x")
    assert dnf_state._verify(config, repo("r")) == system
    own = put(root, "/etc/pki/r.pem", "x")
    assert dnf_state._verify(config, repo("r")) == own
    # [main]'s CA bundle, inherited.
    inherited = put(root, "/etc/pki/main.pem", "x")
    config = dnf_state._Config({"sslcacert": "/etc/pki/main.pem"}, {"r": {}}, {}, True)
    assert dnf_state._verify(config, repo("r")) == inherited


def test_check_targets(root, monkeypatch):
    monkeypatch.setattr(dnf_state, "_verify", lambda config, r: "/ca")
    repos = [
        repo("a", baseurls=["https://h/a/"], date=5),
        repo("b", baseurls=["https://h/b/"]),
        repo("c", baseurls=["file:///c"]),
        repo("d", baseurls=["https://h/d/"]),
    ]
    rows = [
        {"key": "ka", "client_certificate": False},
        {"key": "kb", "client_certificate": True},
        {"key": "kc", "client_certificate": None},
        {"key": "kd", "client_certificate": False},
    ]
    config = dnf_state._Config(
        {}, {"a": {}, "b": {}, "c": {}, "d": {"proxy": "socks5://p"}}, {}, True
    )
    targets = dnf_state.check_targets(repos, rows, config, "/c")
    assert targets[0] == {
        "key": "ka",
        "url": "https://h/a/repodata/repomd.xml",
        "kind": "repomd",
        "detail": None,
        "proxy": None,
        "verify": "/ca",
        "compared": 5,
    }
    assert [t["detail"] for t in targets] == [
        None,
        "client_certificate",
        "file",
        "proxy_scheme",
    ]
    unreadable = dnf_state._Config({}, {}, {}, False)
    targets = dnf_state.check_targets(repos[:1], rows[:1], unreadable, "/c")
    assert targets[0]["detail"] == "config_unreadable" and targets[0]["url"] is None


def test_a_repository_whose_options_are_unknown_is_never_checked(root):
    """Its file unread (dnf 4) or dnf5's repo dump failed: its proxy may be
    there, so neither [main]'s proxy nor DIRECT is guessed (apt's
    config_unreadable rule), and no certificate is assumed absent."""
    r = repo("t", baseurls=["https://h/r/"], file="/etc/yum.repos.d/bad.repo")
    put(root, "/etc/dnf/dnf.conf", "[main]\nproxy=http://main:3128\n")
    put(root, "/etc/yum.repos.d/bad.repo", "junk without a section\n")
    config = dnf_state._config_dnf4({"t": "/etc/yum.repos.d/bad.repo"})
    assert config.readable and not config.known("t")
    row = {"key": "k", "client_certificate": dnf_state._client_certificate(config, r)}
    assert row["client_certificate"] is None
    target = dnf_state.check_targets([r], [row], config, "/c")[0]
    assert target["url"] is None and target["detail"] == "config_unreadable"
    # dnf5: the repo dump failed, the main dump read.
    reader = FakeReader(
        {
            " ".join(dnf_state._dnf(5, "--dump-variables")): (0, "", ""),
        }
    )
    config5 = dnf_state._config_dnf5(reader, {})
    assert config5.readable and not config5.known("t")
    target = dnf_state.check_targets([r], [row], config5, "/c")[0]
    assert target["detail"] == "config_unreadable"


@pytest.mark.parametrize(
    "main,options,detail",
    [
        ({}, {"username": "u"}, "credentials"),
        ({}, {"password": "p"}, "credentials"),
        ({"username": "u"}, {}, "credentials"),
        ({}, {"sslverify": "0"}, "no_verify"),
        ({}, {"sslverify": "False"}, "no_verify"),
        ({"sslverify": "no"}, {}, "no_verify"),
        ({"sslverify": "no"}, {"sslverify": "1"}, None),
        ({}, {"username": " ", "sslverify": "true"}, None),
    ],
)
def test_checks_that_would_prove_nothing_are_skipped(root, main, options, detail):
    """HTTP credentials (an anonymous GET reads 401) or TLS verification off
    (a certificate the agent rejects): dnf fetches, the check cannot. The
    credential itself never leaves the host."""
    r = repo("r", baseurls=["https://h/r/"])
    config = dnf_state._Config(main, {"r": options}, {}, True)
    row = {"key": "k", "client_certificate": False}
    target = dnf_state.check_targets([r], [row], config, "/c")[0]
    assert target["detail"] == detail
    assert (target["url"] is None) == (detail is not None)


NOW = 1797600000


def target(**over):
    t = {
        "key": "k",
        "url": "https://h/r/repodata/repomd.xml",
        "kind": "repomd",
        "detail": None,
        "proxy": None,
        "verify": "/ca",
        "compared": 1797572000,
    }
    t.update(over)
    return t


@pytest.fixture
def fetches(monkeypatch):
    """Answers for apt_state._bounded_fetch, by URL, in order."""
    answers = {}
    seen = []

    def fetch(url, headers, proxy, timeout, verify, key=None):
        seen.append((url, headers, proxy, verify, key))
        answer = answers[url]
        if isinstance(answer, list):
            answer = answer.pop(0)
        if isinstance(answer, Exception):
            raise answer
        # (status, headers, body) reads as a body the fetch read whole.
        return answer if len(answer) == 4 else (*answer, True)

    monkeypatch.setattr(apt_state, "_bounded_fetch", fetch)
    return answers, seen


def test_check_answers(fetches):
    answers, seen = fetches
    answers["https://h/r/repodata/repomd.xml"] = (200, {}, REPOMD.encode())
    assert dnf_state.check_repository(target(proxy="http://p"), NOW) == {
        "outcome": "answered",
        "status": 200,
        "remote_date": "2026-12-18T05:42:45Z",
        "alternate_dates": [],
        "compared_date": "2026-12-18T05:33:20Z",
        "reason": None,
        "detail": None,
    }
    url, headers, proxy, verify, key = seen[0]
    assert "If-Modified-Since" not in headers
    assert headers["User-Agent"].startswith("fivenines-agent/")
    assert (proxy, verify, key) == ("http://p", "/ca", "k")
    answers["https://h/m"] = (200, {}, METALINK.encode())
    result = dnf_state.check_repository(target(url="https://h/m", kind="metalink"), NOW)
    assert result["alternate_dates"] == ["2026-12-17T09:33:20Z", "2026-12-16T05:46:40Z"]


@pytest.mark.parametrize(
    "run_left,whole,outcome,reason",
    [
        # The run's remainder cut the body: the run's time, not the
        # repository's (as apt).
        (5, False, "skipped", "budget"),
        # The check's own 10 s cut it, or it ended there: the repository's.
        (30, False, "rejected", "truncated"),
        (5, True, "rejected", "truncated"),
    ],
)
def test_check_a_body_the_run_cut(
    fetches, monkeypatch, run_left, whole, outcome, reason
):
    monkeypatch.setattr(dnf_state.time, "monotonic", lambda: 1000.0)
    answers, _ = fetches
    answers["https://h/r/repodata/repomd.xml"] = (
        200,
        {},
        REPOMD.encode()[:-20],
        whole,
    )
    result = dnf_state.check_repository(target(), NOW, 1000.0 + run_left)
    assert (result["outcome"], result["reason"]) == (outcome, reason)


@pytest.mark.parametrize(
    "run_left,whole,outcome,reason",
    [
        # Cut before its repomd.xml entry: never the repository's no_date.
        (5, False, "skipped", "budget"),
        (30, False, "rejected", "truncated"),
        # Read to its end without one: the metalink names no date.
        (5, True, "rejected", "no_date"),
    ],
)
def test_check_a_metalink_cut_before_its_entry(
    fetches, monkeypatch, run_left, whole, outcome, reason
):
    monkeypatch.setattr(dnf_state.time, "monotonic", lambda: 1000.0)
    answers, _ = fetches
    answers["https://h/m"] = (200, {}, METALINK.encode()[:160], whole)
    result = dnf_state.check_repository(
        target(url="https://h/m", kind="metalink"), NOW, 1000.0 + run_left
    )
    assert (result["outcome"], result["reason"]) == (outcome, reason)


def test_check_a_metalink_cut_after_its_entry(fetches, monkeypatch):
    # Cut after the repomd.xml entry ends (in the mirror list that follows):
    # what the check reads is whole, the cut does not matter.
    monkeypatch.setattr(dnf_state.time, "monotonic", lambda: 1000.0)
    answers, _ = fetches
    cut = METALINK.encode()[: METALINK.index("</file>") + len("</file>") + 3]
    answers["https://h/m"] = (200, {}, cut, False)
    result = dnf_state.check_repository(
        target(url="https://h/m", kind="metalink"), NOW, 1000.0 + 5
    )
    assert result["outcome"] == "answered"


def test_check_a_body_the_cap_cut(fetches, monkeypatch):
    # Cut at the cap while the run's remainder is the check's deadline: the
    # cap cut it, the repository's (rejected), never the run's time.
    monkeypatch.setattr(dnf_state.time, "monotonic", lambda: 1000.0)
    body = REPOMD.encode()[:-20]
    monkeypatch.setattr(apt_state, "CHECK_READ_BYTES", len(body))
    answers, _ = fetches
    answers["https://h/r/repodata/repomd.xml"] = (200, {}, body, False)
    result = dnf_state.check_repository(target(), NOW, 1000.0 + 5)
    assert (result["outcome"], result["reason"]) == ("rejected", "truncated")


@pytest.mark.parametrize(
    "answer,outcome,status,reason",
    [
        ((200, {}, b"<repomd/>"), "rejected", 200, "no_date"),
        (
            (200, {}, b"<repomd><timestamp>1897600000</timestamp></repomd>"),
            "rejected",
            200,
            "future_date",
        ),
        # Cut before its end: its newest timestamp may be past the cut.
        ((200, {}, REPOMD.encode()[:-20]), "rejected", 200, "truncated"),
        ((404, {}, b""), "http_error", 404, None),
        ((302, {}, b""), "http_error", 302, None),
        (apt_state.CheckFailure("dns"), "error", None, "dns"),
        (apt_state.CheckFailure("timeout"), "error", None, "timeout"),
        (apt_state.FetchStalled(), "skipped", None, "stalled"),
    ],
)
def test_check_outcomes(fetches, answer, outcome, status, reason):
    answers, _ = fetches
    answers["https://h/r/repodata/repomd.xml"] = answer
    result = dnf_state.check_repository(target(), NOW)
    assert (result["outcome"], result["status"], result["reason"]) == (
        outcome,
        status,
        reason,
    )
    assert result["compared_date"] == "2026-12-18T05:33:20Z"


def test_check_timeout_within_the_run_budget_is_a_budget_skip(fetches):
    answers, _ = fetches
    answers["https://h/r/repodata/repomd.xml"] = apt_state.CheckFailure("timeout")
    run_deadline = time.monotonic() + 1
    result = dnf_state.check_repository(target(), NOW, run_deadline)
    assert (result["outcome"], result["reason"]) == ("skipped", "budget")
    result = dnf_state.check_repository(target(), NOW, time.monotonic() + 1000)
    assert (result["outcome"], result["reason"]) == ("error", "timeout")


def test_check_out_of_time(fetches, monkeypatch):
    monkeypatch.setattr(dnf_state, "CHECK_TIMEOUT", -1)
    result = dnf_state.check_repository(target(), NOW, time.monotonic() + 1000)
    assert (result["outcome"], result["reason"]) == ("error", "timeout")
    result = dnf_state.check_repository(target(), NOW, time.monotonic() - 5)
    assert (result["outcome"], result["reason"]) == ("skipped", "budget")


def test_check_redirects(fetches):
    answers, seen = fetches
    first = "https://h/r/repodata/repomd.xml"
    answers[first] = (301, {"location": "/s/repodata/repomd.xml#f"}, b"")
    answers["https://h/s/repodata/repomd.xml"] = (200, {}, REPOMD.encode())
    assert dnf_state.check_repository(target(), NOW)["outcome"] == "answered"
    answers[first] = (302, {"location": "https://h:443/s/repodata/repomd.xml"}, b"")
    answers["https://h:443/s/repodata/repomd.xml"] = (200, {}, REPOMD.encode())
    assert dnf_state.check_repository(target(), NOW)["outcome"] == "answered"
    for location in (
        "http://h/s",
        "https://other/s",
        "https://h:8443/s",
        "https://u@h/s",
        "https://h/s?token=1",
    ):
        answers[first] = (302, {"location": location}, b"")
        result = dnf_state.check_repository(target(), NOW)
        assert (result["outcome"], result["status"], result["reason"]) == (
            "error",
            302,
            "redirect",
        )
    # A MirrorManager redirect may keep the query it was sent.
    mm = "https://mirrors.centos.org/metalink?arch=x86_64&repo=r"
    answers[mm] = (302, {"location": mm}, b"")
    result = dnf_state.check_repository(target(url=mm, kind="metalink"), NOW)
    assert result["reason"] == "redirect" and len(seen) > dnf_state.MAX_REDIRECTS


def test_checked_never_raises(fetches, monkeypatch):
    answers, _ = fetches
    answers["https://h/r/repodata/repomd.xml"] = ValueError("bad")
    assert dnf_state._checked(target(), None)["reason"] == "protocol"
    answers["https://h/r/repodata/repomd.xml"] = (200, {}, REPOMD.encode())
    monkeypatch.setattr(dnf_state, "_now", lambda: NOW)
    assert dnf_state._checked(target(), None)["outcome"] == "answered"


def test_repository_checks_run(fetches, monkeypatch):
    answers, _ = fetches
    answers["https://h/r/repodata/repomd.xml"] = (200, {}, REPOMD.encode())
    monkeypatch.setattr(apt_state, "_new_run_id", lambda: "r1")
    checks = dnf_state.RepositoryChecks()
    targets = [
        target(key="a"),
        target(key="b", url=None, detail="file"),
    ]
    assert checks.due(targets)
    checks.run(targets)
    assert checks.results["a"]["outcome"] == "answered"
    assert checks.results["b"] == {
        "outcome": "skipped",
        "status": None,
        "remote_date": None,
        "alternate_dates": [],
        "compared_date": "2026-12-18T05:33:20Z",
        "reason": "not_checkable",
        "detail": "file",
    }
    assert checks.run_id == "r1" and not checks.due(targets)
    checks.run(targets, budget=0)
    assert checks.results["a"]["reason"] == "budget"


# --- the byte budget (E30) ----------------------------------------------------


def advisory(ident, severity):
    return {"id": ident, "type": "security", "severity": severity}


def synthetic(rows=50, advisories=40, policy_rows=200):
    install = [
        {
            "name": f"pkg{i:03d}",
            "arch": "x86_64",
            "from": "1-1",
            "to": "1-2",
            "key": "k",
            "advisories": [
                advisory(
                    f"RHSA-2026:{j:05d}", ["Low", "Critical", None, "Moderate"][j % 4]
                )
                for j in range(advisories)
            ],
            "withheld_by": None,
        }
        for i in range(rows)
    ]
    policy = [
        {
            "name": f"pol{i:04d}",
            "arch": "noarch",
            "installed": "1-1",
            "installed_all": ["1-1"],
            "candidate": "1-2",
            "versions": [{"evr": "1-2", "keys": ["k" * 64]}],
            "no_repository": False,
        }
        for i in range(policy_rows)
    ]
    return {
        "status": "ok",
        "upgrade": {
            "hash": None,
            "install": install,
            "excluded": [],
            "truncated": {"install": False, "excluded": False},
            "complete": True,
        },
        "policy": {"hash": None, "rows": policy, "truncated": False, "complete": True},
        "package_events": ["x" * 1000] * 1000,
    }


def test_fit_budget_leaves_a_body_under_budget_alone():
    payload = synthetic()
    size = dnf_state._body_size(payload)
    assert size < len(json.dumps(payload))
    before = json.dumps(payload)
    assert dnf_state.fit_budget(payload, size) is payload
    assert json.dumps(payload) == before
    # Steps 1 and 2 never touch a payload without those sections.
    bare = {"status": "ok", "repositories": [{"id": "x" * 100}]}
    assert dnf_state.fit_budget(bare, 10) == {
        "status": "ok",
        "repositories": [{"id": "x" * 100}],
    }


def test_fit_budget_keeps_the_most_severe_advisory():
    payload = synthetic(policy_rows=0)
    budget = dnf_state._body_size(payload) - 1
    dnf_state.fit_budget(payload, budget)
    assert payload["upgrade"]["truncated"] == {
        "install": False,
        "excluded": False,
        "advisories": True,
    }
    assert {
        tuple(r["advisories"][0].items()) for r in payload["upgrade"]["install"]
    } == {(("id", "RHSA-2026:00001"), ("type", "security"), ("severity", "Critical"))}
    assert all(len(r["advisories"]) == 1 for r in payload["upgrade"]["install"])
    assert payload["policy"]["truncated"] is False
    assert dnf_state._body_size(payload) <= budget


def test_fit_budget_cuts_the_excluded_rows_advisories_too():
    """p2 outside-voice#2: E30's one-advisory cut applies to every upgrade
    row, the excluded list's included."""
    payload = synthetic(rows=0, policy_rows=0)
    payload["upgrade"]["excluded"] = synthetic(rows=20, policy_rows=0)["upgrade"][
        "install"
    ]
    budget = dnf_state._body_size(payload) - 1
    dnf_state.fit_budget(payload, budget)
    excluded = payload["upgrade"]["excluded"]
    assert all(len(r["advisories"]) == 1 for r in excluded)
    assert excluded[0]["advisories"][0]["severity"] == "Critical"
    assert payload["upgrade"]["truncated"]["advisories"] is True
    assert dnf_state._body_size(payload) <= budget
    # An excluded list that is null or not a list is left alone.
    for value in (None, "junk"):
        payload = {"upgrade": {"install": [], "excluded": value}}
        dnf_state.fit_budget(payload, 1)
        assert payload == {"upgrade": {"install": [], "excluded": value}}


def test_survivor_does_not_depend_on_the_order():
    items = [
        advisory("B", "Important"),
        advisory("A", "Important"),
        advisory("C", "Moderate"),
        "junk",
        {"id": None},
    ]
    for shuffled in (items, list(reversed(items)), items[2:] + items[:2]):
        assert dnf_state._survivor(shuffled) == advisory("A", "Important")
    assert dnf_state._survivor(["junk", {"id": "Z"}]) == {"id": "Z"}


def test_fit_budget_cuts_policy_from_the_end_of_name_order():
    payload = synthetic(rows=2, advisories=1)
    payload["policy"]["rows"].reverse()
    payload["policy"]["rows"].append("junk")
    full = dnf_state._body_size(payload)
    budget = full - 5000
    dnf_state.fit_budget(payload, budget)
    rows = payload["policy"]["rows"]
    assert payload["policy"]["truncated"] is True
    assert "advisories" not in payload["upgrade"]["truncated"]
    assert rows[0] == "junk"
    names = [r["name"] for r in rows[1:]]
    assert names == sorted(names) and names[0] == "pol0000"
    assert dnf_state._body_size(payload) <= budget
    # As many rows as fit: one more would not.
    assert full - dnf_state._body_size(payload) < 5000 + 2 * len(json.dumps(rows[-1]))


def test_fit_budget_cuts_policy_again_after_the_estimate(monkeypatch):
    payload = synthetic(rows=0, policy_rows=10)
    sizes = iter([10**9, 10**9, 10**9, 10**9, 0])
    real = dnf_state._body_size
    monkeypatch.setattr(dnf_state, "_body_size", lambda p: next(sizes, None) or real(p))
    dnf_state.fit_budget(payload, 10**9 - 1)
    assert payload["policy"]["truncated"] is True
    assert len(payload["policy"]["rows"]) < 10


def test_fit_budget_unknown_shapes():
    payload = {"upgrade": {"install": ["junk", {"advisories": "x"}], "truncated": None}}
    payload["policy"] = {"rows": None}
    dnf_state.fit_budget(payload, 1)
    assert payload == {
        "upgrade": {"install": ["junk", {"advisories": "x"}], "truncated": None},
        "policy": {"rows": None},
    }
    payload = {"upgrade": {"install": [{"advisories": [{"id": "b"}, {"id": "a"}]}]}}
    dnf_state.fit_budget(payload, 1)
    assert payload["upgrade"] == {
        "install": [{"advisories": [{"id": "a"}]}],
        "truncated": {"advisories": True},
    }


# --- the read -----------------------------------------------------------------


class _Read:
    def __init__(self, main):
        self.config = dnf_state._Config(main, {}, {}, True)


def test_consistent_read_retries_once_then_is_busy(monkeypatch):
    snapshots = iter([1, 2, 3, 3])
    watched = []
    monkeypatch.setattr(
        dnf_state,
        "_snapshot",
        lambda cache, dirs, locks: watched.append((cache, dirs, locks))
        or next(snapshots),
    )
    monkeypatch.setattr(dnf_state, "_read_once", lambda *a: _Read({}))
    monkeypatch.setattr(dnf_state, "_ini", lambda path: None)
    assert dnf_state._consistent_read(None, 4, {}).config.main == {}
    # dnf 4: dnf.conf's reposdir (unreadable here: the default), the vars.
    assert watched[0] == (
        dnf_state.DNF4_CACHE,
        dnf_state.DNF4_REPOSDIRS + dnf_state.DNF4_VARSDIRS,
        True,
    )
    snapshots = iter([1, 2, 3, 4])
    with pytest.raises(dnf_state.DnfStateError) as e:
        dnf_state._consistent_read(None, 4, {})
    assert e.value.reason == "busy"
    # dnf.conf naming another reposdir during the read: a move.
    reads = iter([_Read({"reposdir": "/a"}), _Read({"reposdir": "/a"})])
    monkeypatch.setattr(dnf_state, "_read_once", lambda *a: next(reads))
    snapshots = iter([1, 1, 1, 1])
    watched.clear()
    assert dnf_state._consistent_read(None, 4, {}).config.main == {"reposdir": "/a"}
    assert watched[-1][1][0] == "/a"


DUMP_MAIN = " ".join(dnf_state._dnf(5, "--dump-main-config"))


def _main_dump(**main):
    text = "".join(f"{k} = {v}\n" for k, v in main.items())
    return (0, "======== Main configuration: ========\n" + text, "")


def test_consistent_read_dnf5_reads_its_configuration_between_the_snapshots(
    monkeypatch,
):
    """dnf5's configuration is dumped inside each attempt, between its two
    snapshots: a retry never reads the listing with the first attempt's
    proxy or options. The defaults are watched first; a dump naming other
    directories costs one dump, not the retry."""
    events = []
    snapshots = iter([1, 1])
    monkeypatch.setattr(
        dnf_state,
        "_snapshot",
        lambda cache, dirs, locks: events.append(("snapshot", cache, locks))
        or next(snapshots),
    )

    def read_once(reader, version, osr, config):
        events.append(("read", config.repos))
        return _Read(config.main)

    monkeypatch.setattr(dnf_state, "_read_once", read_once)
    default = dict(dnf_state.DNF5_DEFAULT_MAIN)
    reader = FakeReader({DUMP_MAIN: _main_dump(**default)})
    assert dnf_state._consistent_read(reader, 5, {}).config.main == default
    assert events == [
        ("snapshot", "/var/cache/libdnf5", True),
        ("read", {}),
        ("snapshot", "/var/cache/libdnf5", True),
    ]
    assert reader.calls.count(DUMP_MAIN) == 1
    # Another cache directory: the snapshots watch dnf5's own.
    events.clear()
    snapshots = iter([1, 1, 1])
    reader = FakeReader({DUMP_MAIN: _main_dump(system_cachedir="/srv/c")})
    assert dnf_state._consistent_read(reader, 5, {}).config.main == {
        "system_cachedir": "/srv/c"
    }
    assert events == [
        ("snapshot", "/var/cache/libdnf5", True),
        ("snapshot", "/srv/c", True),
        ("read", {}),
        ("snapshot", "/srv/c", True),
    ]
    # A configuration that moves between two dumps: busy.
    dumps = iter(
        [_main_dump(system_cachedir="/a"), _main_dump(system_cachedir="/b")] * 2
    )

    class Moving(FakeReader):
        def run(self, argv):
            if " ".join(argv) == DUMP_MAIN:
                return next(dumps)
            return super().run(argv)

    snapshots = iter([1] * 10)
    with pytest.raises(dnf_state.DnfStateError) as e:
        dnf_state._consistent_read(Moving({}), 5, {})
    assert e.value.reason == "busy"


def test_read_once_dnf5_reads_the_release_on_amazon_linux_only(monkeypatch):
    caches = []
    monkeypatch.setattr(
        dnf_state,
        "read_dnf5_listing",
        lambda reader, cache_dir: caches.append(cache_dir) or ([], False),
    )
    monkeypatch.setattr(dnf_state, "_system_release", lambda reader: ("a", "b", "c"))
    reader = FakeReader({})
    config = dnf_state._Config({"system_cachedir": "/srv/cache"}, {}, {}, True)
    state = dnf_state._read_once(reader, 5, {"ID": "fedora"}, config)
    assert state.config is config and state.packages is None
    assert state.release == (None, None, None)
    # The listing reads dnf5's own system cache directory.
    assert caches == ["/srv/cache"]
    state = dnf_state._read_once(reader, 5, {"ID": "amzn"}, config)
    assert state.release == ("a", "b", "c")


HELP5 = " ".join(dnf_state._dnf(5, *dnf_state.DNF5_HELP_ARGS))
HELP_WITH_JSON = (
    "Usage:\n  dnf5 [GLOBAL OPTIONS] repo info [OPTIONS] [ARGUMENTS] \n"
    "Options:\n  --all                         Show all repositories.\n"
    "  --json                        Request json output format\n"
)
HELP_WITHOUT_JSON = (
    "Usage:\n  dnf5 [GLOBAL OPTIONS] repo info [OPTIONS] [ARGUMENTS] \n"
    "Options:\n  --all                         Show all repositories.\n"
    "  Shows --json nowhere as an option.\n"
)


def test_binary_identity(root, monkeypatch):
    binary = put(root, "/bin/dnf5", b"x")
    monkeypatch.setattr(dnf_state.shutil, "which", lambda name, path=None: binary)
    st = os.stat(binary)
    assert dnf_state._binary_identity("dnf5") == (
        binary,
        st.st_dev,
        st.st_ino,
        st.st_size,
        st.st_mtime_ns,
    )
    os.unlink(binary)
    assert dnf_state._binary_identity("dnf5") is None
    monkeypatch.setattr(dnf_state.shutil, "which", lambda name, path=None: None)
    assert dnf_state._binary_identity("dnf5") is None


def test_dnf5_lists_json_reads_the_help_once_per_binary(monkeypatch):
    """The ruling: --json only when `repo info --help` lists it, the answer
    cached per binary (path and stat), asked again once the binary changed."""
    monkeypatch.setattr(dnf_state, "_json_support", None)
    identity = ["/usr/bin/dnf5", 1, 2, 3, 4]
    monkeypatch.setattr(dnf_state, "_binary_identity", lambda name: tuple(identity))
    reader = FakeReader({HELP5: (0, HELP_WITH_JSON, "")})
    assert dnf_state.dnf5_lists_json(reader) is True
    assert dnf_state.dnf5_lists_json(reader) is True
    assert reader.calls == [HELP5]
    # An upgraded dnf5 (another inode, size, mtime) is asked again.
    identity[2] = 9
    reader.answers[HELP5] = (0, HELP_WITHOUT_JSON, "")
    assert dnf_state.dnf5_lists_json(reader) is False
    assert dnf_state.dnf5_lists_json(reader) is False
    assert reader.calls == [HELP5, HELP5]


def test_dnf5_lists_json_without_a_binary_identity(monkeypatch):
    """No path or stat to key on: asked every read, nothing cached."""
    monkeypatch.setattr(dnf_state, "_json_support", None)
    monkeypatch.setattr(dnf_state, "_binary_identity", lambda name: None)
    reader = FakeReader({HELP5: (0, HELP_WITH_JSON, "")})
    assert dnf_state.dnf5_lists_json(reader) is True
    assert dnf_state.dnf5_lists_json(reader) is True
    assert reader.calls == [HELP5, HELP5]
    assert dnf_state._json_support is None


@pytest.mark.parametrize(
    "answer, reason",
    [
        ((1, "", "Unknown argument"), "dnf_failed"),
        (dnf_state.DnfStateError("timeout"), "timeout"),
        (dnf_state.DnfStateError("command_failed"), "command_failed"),
    ],
)
def test_dnf5_help_failures_are_read_errors(monkeypatch, answer, reason):
    """A help that fails is the read's error, and nothing is cached."""
    monkeypatch.setattr(dnf_state, "_json_support", None)
    monkeypatch.setattr(dnf_state, "_binary_identity", lambda name: ("p", 1))
    with pytest.raises(dnf_state.DnfStateError) as e:
        dnf_state.dnf5_lists_json(FakeReader({HELP5: answer}))
    assert e.value.reason == reason
    assert dnf_state._json_support is None


def test_collect_a_dnf5_without_json_is_unavailable(monkeypatch):
    """A dnf5 whose listing takes no --json: {status: unavailable, manager:
    dnf}, and nothing past the help is run."""
    monkeypatch.setattr(dnf_state, "_json_support", None)
    monkeypatch.setattr(dnf_state, "_binary_identity", lambda name: None)
    monkeypatch.setattr(dnf_state, "read_os_release", lambda: {"ID": "fedora"})
    calls = []

    def run(argv, **_kwargs):
        calls.append(argv)
        return subprocess.CompletedProcess(
            argv, 0, stdout=HELP_WITHOUT_JSON.encode(), stderr=b""
        )

    monkeypatch.setattr(dnf_state.subprocess, "run", run)
    checks = dnf_state.RepositoryChecks()
    assert dnf_state.collect(checks, 5, run_checks=True) == {
        "status": "unavailable",
        "manager": "dnf",
    }
    assert calls == [dnf_state._dnf(5, *dnf_state.DNF5_HELP_ARGS)]


@pytest.mark.parametrize(
    "dump, expected",
    [
        ((1, "", "Error"), {"status": "error", "reason": "dnf_failed"}),
        ((0, "======== Main configuration: ========\n", ""), {"status": "unavailable"}),
        (
            (0, "======== Main configuration: ========\nsystem_cachedir = c\n", ""),
            {"status": "unavailable"},
        ),
    ],
)
def test_collect_dnf5_needs_its_system_cache_directory(monkeypatch, dump, expected):
    """dnf5's main dump failing is dnf failing (dnf_failed); one naming no
    absolute system cache is a dnf5 never probed (unavailable, once a day):
    the listing never reads a guessed cache directory."""
    monkeypatch.setattr(dnf_state, "_json_support", None)
    monkeypatch.setattr(dnf_state, "_binary_identity", lambda name: None)
    monkeypatch.setattr(dnf_state, "read_os_release", lambda: {"ID": "fedora"})
    answers = {
        tuple(dnf_state._dnf(5, *dnf_state.DNF5_HELP_ARGS)): (0, HELP_WITH_JSON, ""),
        tuple(dnf_state._dnf(5, "--dump-main-config")): dump,
    }
    calls = []

    def run(argv, **_kwargs):
        calls.append(tuple(argv))
        rc, out, err = answers.get(tuple(argv), (1, "", ""))
        return subprocess.CompletedProcess(
            argv, rc, stdout=out.encode(), stderr=err.encode()
        )

    monkeypatch.setattr(dnf_state.subprocess, "run", run)
    payload = dnf_state.collect(dnf_state.RepositoryChecks(), 5, run_checks=False)
    expected = dict(expected)
    if expected["status"] == "error":
        expected.update(dnf_state.naming(5))
    else:
        expected["manager"] = "dnf"
    assert payload == expected
    # Never the listing.
    assert tuple(dnf_state.dnf5_listing_argv(dnf_state.DNF5_CACHE)) not in calls
    assert not any("repo info --json" in " ".join(c) for c in calls)


def test_collect_gives_dnf5_a_private_home_removed_after(monkeypatch):
    """The agent's home is root's: dnf5 gets a private 0700 directory for its
    user state and cache, removed once the read is done (dnf 4 none)."""
    monkeypatch.setattr(dnf_state, "_json_support", None)
    monkeypatch.setattr(dnf_state, "_binary_identity", lambda name: None)
    monkeypatch.setattr(dnf_state, "read_os_release", lambda: {"ID": "fedora"})
    seen = []

    def run(argv, env, **_kwargs):
        home = os.path.dirname(env["XDG_STATE_HOME"])
        seen.append(home)
        assert os.path.isdir(home)
        assert stat_mode(home) == 0o700
        assert env["XDG_CACHE_HOME"] == os.path.join(home, "cache")
        return subprocess.CompletedProcess(
            argv, 0, stdout=HELP_WITHOUT_JSON.encode(), stderr=b""
        )

    monkeypatch.setattr(dnf_state.subprocess, "run", run)
    checks = dnf_state.RepositoryChecks()
    assert dnf_state.collect(checks, 5, run_checks=False)["status"] == "unavailable"
    assert len(seen) == 1 and not os.path.exists(seen[0])
    homes = []
    monkeypatch.setattr(
        dnf_state,
        "_collect",
        lambda reader, *args: homes.append(reader.home) or {"status": "x"},
    )
    assert dnf_state.collect(checks, 4, run_checks=False) == {"status": "x"}
    assert homes == [None]


def test_collect_without_a_private_home_posts_an_error(monkeypatch):
    """A temporary directory that cannot be made (ENOSPC, EROFS) is an
    agent-side error naming the manager, never an exception the worker
    swallows."""

    def refuse(**_kwargs):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(dnf_state.tempfile, "TemporaryDirectory", refuse)
    checks = dnf_state.RepositoryChecks()
    assert dnf_state.collect(checks, 5, run_checks=False) == {
        "status": "error",
        "reason": "command_failed",
        "manager": "dnf",
        "dnf_version": 5,
    }


def stat_mode(path):
    return os.stat(path).st_mode & 0o777


def test_unread_repo_files(root, monkeypatch):
    """dnf 4 leaves out a .repo file it cannot read, silently: the agent
    looks for one in dnf's reposdir (the default, or dnf.conf's)."""
    config = dnf_state._Config({}, {}, {}, True)
    assert dnf_state._unread_repo_files(config) is False
    put(root, "/etc/yum.repos.d/a.repo", "[a]\n")
    put(root, "/etc/yum.repos.d/secret.repo", "[s]\n")
    put(root, "/etc/yum.repos.d/notes.txt", "")
    denied = {"secret.repo", "notes.txt"}
    real_access = os.access
    monkeypatch.setattr(
        dnf_state.os,
        "access",
        lambda path, mode: os.path.basename(path) not in denied
        and real_access(path, mode),
    )
    assert dnf_state._unread_repo_files(config) is True
    denied = {"notes.txt"}
    assert dnf_state._unread_repo_files(config) is False
    # dnf.conf's reposdir replaces the default (comma or space separated).
    denied = {"secret.repo"}
    put(root, "/srv/repos/b.repo", "[b]\n")
    other = dnf_state._Config({"reposdir": " /srv/repos, /none"}, {}, {}, True)
    assert dnf_state._unread_repo_files(other) is False
    # A directory that cannot be listed hides its files too.
    real_listdir = os.listdir

    def listdir(path):
        if path.endswith("srv/repos"):
            raise PermissionError(13, "denied")
        return real_listdir(path)

    monkeypatch.setattr(dnf_state.os, "listdir", listdir)
    assert dnf_state._unread_repo_files(other) is True


def test_collect_error_names_the_manager(monkeypatch):
    def fail(*args):
        raise dnf_state.DnfStateError("dnf_failed")

    monkeypatch.setattr(dnf_state, "_consistent_read", fail)
    monkeypatch.setattr(dnf_state, "read_os_release", lambda: {"ID": "rocky"})
    checks = dnf_state.RepositoryChecks()
    assert dnf_state.collect(checks, 4, run_checks=False) == {
        "status": "error",
        "reason": "dnf_failed",
        "manager": "dnf",
        "dnf_version": 4,
    }
    monkeypatch.setattr(dnf_state, "_config_dnf5", fail)
    monkeypatch.setattr(dnf_state, "dnf5_lists_json", lambda reader: True)
    assert dnf_state.collect(checks, 5, run_checks=False)["dnf_version"] == 5
    monkeypatch.setattr(apt_state, "checks_enabled", lambda: False)
    assert dnf_state.collect(checks, 5)["reason"] == "dnf_failed"


def test_a_rotated_log_makes_the_run_incomplete(root):
    """E14: a log that starts after dnf's last confirmation of a failing
    repository (logrotate kept only the newest lines) may hide the start of
    its run: run_complete false; read whole, the run is complete."""
    r = repo("dead", baseurls=["https://h/dead/"], confirmed=1797585000)
    keys = {"dead": "k"}
    rotated = DNF4_LOG
    put(root, dnf_state.DNF4_LOG, rotated)
    rows, _ = dnf_state._repo_errors(4, [r], keys, "/var/cache/dnf", 1797610000, {})
    assert rows[0]["run_complete"] is False
    whole = "2026-12-18T09:00:00+0000 INFO --- logging initialized ---\n" + DNF4_LOG
    put(root, dnf_state.DNF4_LOG, whole)
    rows, _ = dnf_state._repo_errors(4, [r], keys, "/var/cache/dnf", 1797610000, {})
    assert rows[0]["run_complete"] is True
    assert rows[0]["refreshes"] == 2
