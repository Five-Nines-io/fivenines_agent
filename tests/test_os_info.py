"""The uname dict carries Python 3.12's Windows release word on any Python."""

import platform
import sys
from types import SimpleNamespace

import pytest

from fivenines_agent import os_info


def _uname(system, release, version):
    return platform.uname_result(system, "host", release, version, "AMD64")


def _windows(monkeypatch, release, version, product_type):
    """A Windows host as Python 3.11's platform module reports it."""
    monkeypatch.setattr(
        os_info.platform, "uname", lambda: _uname("Windows", release, version)
    )
    monkeypatch.setattr(
        sys,
        "getwindowsversion",
        lambda: SimpleNamespace(product_type=product_type),
        raising=False,
    )


@pytest.mark.parametrize(
    "version, product_type, expected",
    [
        # Windows 11 24H2 and Server 2025 share build 26100.
        ("10.0.26100", 1, "11"),
        ("10.0.26100", 3, "2025Server"),
        # A domain controller (type 2) is a server too, as in Python 3.12.
        ("10.0.20348", 2, "2022Server"),
        ("10.0.20348", 3, "2022Server"),
        ("10.0.17763", 3, "2019Server"),
        ("10.0.14393", 3, "2016Server"),
        ("10.0.19045", 1, "10"),
        ("10.0.22000", 1, "11"),
        ("10.0.21999", 1, "10"),
        ("10.1.0", 1, "post11"),
        ("10.1.0", 3, "post2025Server"),
        ("6.3.9600", 3, "2012ServerR2"),
        ("6.3.9600", 1, "8.1"),
    ],
)
def test_windows_release_words(monkeypatch, version, product_type, expected):
    _windows(monkeypatch, "10", version, product_type)
    info = os_info.uname_dict()
    assert info["release"] == expected
    # Everything else is platform's own.
    assert info == {**_uname("Windows", "10", version)._asdict(), "release": expected}


@pytest.mark.skipif(sys.version_info < (3, 12), reason="tables added in 3.12")
@pytest.mark.parametrize(
    "version, is_client",
    [
        (v, c)
        for c in (True, False)
        for v in (
            "10.0.26100",
            "10.0.20348",
            "10.0.19045",
            "10.1.0",
            "6.3.9600",
            "5.2.3790",
        )
    ],
)
def test_tables_match_this_pythons_platform_module(version, is_client):
    """On Python 3.12+ the words are the interpreter's own."""
    intversion = tuple(map(int, version.split(".")))
    ours = (
        os_info._WIN32_CLIENT_RELEASES if is_client else os_info._WIN32_SERVER_RELEASES
    )
    theirs = (
        platform._WIN32_CLIENT_RELEASES  # type: ignore[attr-defined]
        if is_client
        else platform._WIN32_SERVER_RELEASES  # type: ignore[attr-defined]
    )
    assert ours == theirs
    assert next(r for v, r in ours if v <= intversion) == next(
        r for v, r in theirs if v <= intversion
    )


def test_getwindowsversion_raising_keeps_platforms_word(monkeypatch):
    _windows(monkeypatch, "10", "10.0.26100", 3)

    def boom():
        raise OSError("no")

    monkeypatch.setattr(sys, "getwindowsversion", boom, raising=False)
    assert os_info.uname_dict()["release"] == "10"


def test_missing_product_type_keeps_platforms_word(monkeypatch):
    _windows(monkeypatch, "10", "10.0.26100", 3)
    monkeypatch.setattr(
        sys, "getwindowsversion", lambda: SimpleNamespace(), raising=False
    )
    assert os_info.uname_dict()["release"] == "10"


@pytest.mark.parametrize("version", ["", "10.0.x", "32bit"])
def test_unparseable_version_keeps_platforms_word(monkeypatch, version):
    _windows(monkeypatch, "10", version, 3)
    assert os_info.uname_dict()["release"] == "10"


def test_version_older_than_every_entry_keeps_platforms_word(monkeypatch):
    _windows(monkeypatch, "NT", "4.0.1381", 3)
    assert os_info.uname_dict()["release"] == "NT"


def test_already_new_words_are_unchanged(monkeypatch):
    """A 3.12+ binary already reports these words; recomputing changes nothing."""
    _windows(monkeypatch, "2025Server", "10.0.26100", 3)
    assert os_info.uname_dict()["release"] == "2025Server"


def test_windows_without_getwindowsversion_is_untouched(monkeypatch):
    monkeypatch.setattr(
        os_info.platform, "uname", lambda: _uname("Windows", "10", "10.0.26100")
    )
    monkeypatch.delattr(sys, "getwindowsversion", raising=False)
    assert os_info.uname_dict() == _uname("Windows", "10", "10.0.26100")._asdict()


@pytest.mark.parametrize(
    "system, release, version",
    [
        ("Linux", "6.8.0-149-generic", "#1 SMP PREEMPT_DYNAMIC"),
        ("Darwin", "24.1.0", "Darwin Kernel Version 24.1.0"),
    ],
)
def test_other_systems_are_untouched(monkeypatch, system, release, version):
    monkeypatch.setattr(
        os_info.platform, "uname", lambda: _uname(system, release, version)
    )
    # Even if something answered getwindowsversion, a non-Windows uname is left alone.
    monkeypatch.setattr(
        sys,
        "getwindowsversion",
        lambda: pytest.fail("getwindowsversion must not be called"),
        raising=False,
    )
    assert os_info.uname_dict() == _uname(system, release, version)._asdict()


def test_real_uname_on_this_host():
    """Unpatched. On Windows (the windows.yml test job, a Windows Server
    runner) the real product type and build pick the word; elsewhere the dict
    is exactly platform.uname()'s."""
    info = os_info.uname_dict()
    if sys.platform == "win32":
        print(f"uname on this runner: {info}")
        winver = sys.getwindowsversion()
        assert info["system"] == "Windows"
        if winver.product_type == 1:
            assert info["release"] in ("10", "11", "post11")
        else:
            assert info["release"].endswith("Server")
            if winver.platform_version[:3] >= (10, 0, 26100):
                assert info["release"] in ("2025Server", "post2025Server")
    else:
        assert info == platform.uname()._asdict()
