"""Cross-repo yum_state contract round-trip (YUM.1, fivenines_server#3246).

SHARED FIXTURE: fixtures/yum_state_contract_payload.json, which the server
copies byte for byte (YUM.2). The agent repo is the source of truth; the two
copies change only in lockstep.

Each scenario's recorded inputs (fixtures/yum_state/<scenario>/: the
commands' outputs by exact argv, the host files with their mtimes and
ctimes, the repository checks' HTTPS answers) are replayed through the real
yum reader, which must produce the scenario's payload exactly; the messages
the worker posts in the other cases are produced here too, and the key
examples recomputed.
"""

import hashlib
import os
import shlex
import sys
from unittest import mock

import pytest

from fivenines_agent import apt_state, dnf_state, package_state, yum_state
from tests.yum_state_replay import (
    CONTRACT_PATH,
    collect,
    load_contract,
    load_inputs,
    replayed,
)

pytestmark = pytest.mark.skipif(
    sys.platform == "win32", reason="yum_state reads Red Hat-family hosts"
)

CONTRACT = load_contract()
SCENARIOS = CONTRACT["scenarios"]

CONTAINERS = (
    "al2",
    "al2_https_list",
    "centos7_confirmed",
    "centos7_cookieless",
    "centos7_stock",
    "centos7_vault",
    "ol7",
    "sl7",
    "ubi7",
)
MACHINES = ("centos7_vm_booted", "centos7_vm_pending", "centos7_vm_rebooted")
CHECKED = ("al2_https_list", "centos7_vault", "ol7", "ubi7")


# What a report says of the repositories whose ids no list holds. CentOS 7's `base` has
# two sources here: the stock mirror list and the vault.
MARKS = {
    "(8aadf0f9)": "base",
    "(092921e5)": "base",
    "(4439cb3b)": "deadprobe",
    "(c0aaeeff)": "nocacheprobe",
    "(79e31cc8)": "amzn2-core-cdn",
}


def by_id(payload):
    return {MARKS.get(r["id"], r["id"]): r for r in payload["repositories"]}


@pytest.mark.parametrize("name", sorted(SCENARIOS))
def test_scenario_round_trip(name, tmp_path):
    assert collect(name, tmp_path) == SCENARIOS[name]["payload"]


@pytest.mark.parametrize("name", sorted(SCENARIOS))
def test_scenario_runs_the_recorded_listing_and_nothing_unrecorded(name, tmp_path):
    """Every command the reader runs was recorded with that exact argv (the
    harness refuses any other); the listing, rpm -qa and the release provide
    always run. What the reader leaves unasked: the owners of .repo files
    holding no enabled repository, and the /boot kernel in a container."""
    seen = []
    collect(name, tmp_path, seen)
    recorded = load_inputs(name)["commands"]
    assert set(seen) <= set(recorded)
    listing = [k for k in seen if k.startswith("yum ")]
    assert len(set(listing)) == 1
    unasked = set(recorded) - set(seen)
    for command in unasked:
        assert command.startswith("rpm -qf "), command
        if "/boot/vmlinuz-" in command:
            assert name in CONTAINERS
    assert load_inputs(name)["about"] == SCENARIOS[name]["about"]


def test_scenarios_cover_the_probed_systems():
    assert sorted(SCENARIOS) == sorted(CONTAINERS + MACHINES)
    for name, scenario in SCENARIOS.items():
        payload = scenario["payload"]
        assert payload["manager"] == "yum"
        assert "dnf_version" not in payload
        assert ("subscription" in payload) is (name == "ubi7")
        for row in payload["repositories"]:
            # Y48: never `loaded`.
            assert "loaded" not in row
        for key in ("repo_errors", "periodic", "release", "excluded"):
            assert key not in payload
        assert set(payload["truncated"]) == {"repositories", "reboot_pkgs"}
        assert payload["truncated"] == {"repositories": False, "reboot_pkgs": False}
    for name in CONTAINERS:
        reboot = SCENARIOS[name]["payload"]["reboot"]
        assert reboot["container"] == "docker"
        assert reboot["kernel"] is None
    for name in MACHINES:
        assert SCENARIOS[name]["payload"]["reboot"]["container"] is None


def test_os_release_fixtures_of_the_ol7_and_sl7_images():
    """Y34, Y43: Oracle Linux 7 (ID_LIKE fedora alone) and Scientific Linux
    7 are yum releases by DNF.3's detection and of the reader's set."""
    for name, (ident, like) in {
        "ol7": ("ol", "fedora"),
        "sl7": ("scientific", "rhel centos fedora"),
    }.items():
        payload = SCENARIOS[name]["payload"]
        assert payload["os"] == {"id": ident, "version_id": "7.9"}
        osr = {"ID": ident, "ID_LIKE": like, "VERSION_ID": "7.9"}
        assert dnf_state.yum_release(osr)
        assert yum_state.runs_on(osr)


def test_releasever_and_basearch_from_the_expansion():
    """Y21: a stock CentOS 7 lists nothing and still sends both."""
    stock = SCENARIOS["centos7_stock"]["payload"]
    assert stock["basearch"] == "x86_64"
    assert {r["releasever"] for r in stock["repositories"]} == {"7"}
    assert {r["has_metadata"] for r in stock["repositories"]} == {False}
    assert list(by_id(stock)) == ["base", "extras", "updates"]
    assert {r["releasever"] for r in SCENARIOS["ubi7"]["payload"]["repositories"]} == {
        "7Server"
    }
    assert {r["releasever"] for r in SCENARIOS["ol7"]["payload"]["repositories"]} == {
        "7Server"
    }
    assert SCENARIOS["al2"]["payload"]["repositories"][0]["releasever"] == "2"


def test_never_fetched_repository_is_sent_without_metadata():
    """Y3 and P1: nocacheprobe, configured after the refresh, is disabled
    for the listing and sent without metadata; once fetched it keeps its
    key (Y6)."""
    vault = by_id(SCENARIOS["centos7_vault"]["payload"])["nocacheprobe"]
    assert vault["has_metadata"] is False
    assert vault["date"] is None and vault["confirmed_age_s"] is None
    assert vault["release_package"] is None
    confirmed = by_id(SCENARIOS["centos7_confirmed"]["payload"])["nocacheprobe"]
    assert confirmed["has_metadata"] is True
    assert confirmed["key"] == vault["key"]
    assert "--disablerepo=nocacheprobe" in " ".join(
        load_inputs("centos7_vault")["commands"]
    )


def test_a_failed_root_run_leaves_counted_metadata_without_a_cookie():
    """Y7, Y35: the cookie-less cache counts by repomd.xml's ctime, sent
    with metadata and a null cookie; the cookie's return ends it."""
    cookieless = by_id(SCENARIOS["centos7_cookieless"]["payload"])
    for repo_id in ("base", "extras", "updates"):
        assert cookieless[repo_id]["has_metadata"] is True
        assert cookieless[repo_id]["confirmed_age_s"] is None
    for repo_id in ("deadprobe", "nocacheprobe"):
        assert cookieless[repo_id]["has_metadata"] is False
    confirmed = by_id(SCENARIOS["centos7_confirmed"]["payload"])
    for repo_id in ("base", "extras", "updates", "nocacheprobe"):
        assert confirmed[repo_id]["confirmed_age_s"] is not None
    for repo_id in ("base", "extras", "updates"):
        assert confirmed[repo_id]["date"] == cookieless[repo_id]["date"]
    assert "deadprobe" not in confirmed


def test_machine_scenarios_read_the_reboot_moments():
    """Y12: the three moments of a kernel and glibc update, the kernel owned
    through /boot/vmlinuz-<release>."""
    old, new = "3.10.0-1160.80.1.el7", "3.10.0-1160.119.1.el7"
    booted = SCENARIOS["centos7_vm_booted"]["payload"]["reboot"]
    assert booted["required"] is False and booted["pkgs"] == []
    assert booted["kernel"]["owner"] == {"name": "kernel", "arch": "x86_64", "evr": old}
    assert booted["kernel"]["installed"] == [old]
    pending = SCENARIOS["centos7_vm_pending"]["payload"]["reboot"]
    assert pending["required"] is True
    assert pending["pkgs"] == ["glibc", "kernel", "linux-firmware"]
    assert pending["since_age_s"] is not None
    assert pending["kernel"]["release"] == old + ".x86_64"
    assert pending["kernel"]["owner"]["evr"] == old
    assert sorted(pending["kernel"]["installed"]) == sorted([old, new])
    rebooted = SCENARIOS["centos7_vm_rebooted"]["payload"]["reboot"]
    assert rebooted["required"] is False and rebooted["pkgs"] == []
    assert rebooted["kernel"]["owner"]["evr"] == new
    for name in ("centos7_vm_booted", "centos7_vm_pending", "centos7_vm_rebooted"):
        command = f"/boot/vmlinuz-{load_inputs(name)['uname_release']}"
        assert any(command in k for k in load_inputs(name)["commands"])


def test_check_scenarios():
    for name, scenario in SCENARIOS.items():
        payload = scenario["payload"]
        assert payload["checks"]["enabled"] is (name in CHECKED)
        if name not in CHECKED:
            assert all(r["check"] is None for r in payload["repositories"])
    for name in ("centos7_vault", "ol7", "ubi7"):
        for row in SCENARIOS[name]["payload"]["repositories"]:
            assert row["check"]["outcome"] == "answered", (name, row["id"])
            assert row["check"]["compared_date"] == row["date"]


def test_the_al2_guid_trap():
    """Y8: AL2's plain-HTTP regional list is never checked (never its cached
    mirrorlist.txt); an HTTPS list is fetched now, then its first mirror."""
    repos = by_id(SCENARIOS["al2_https_list"]["payload"])
    assert repos["amzn2-core"]["check"]["reason"] == "not_checkable"
    assert repos["amzn2-core"]["check"]["detail"] == "plain_http"
    cdn = repos["amzn2-core-cdn"]
    assert cdn["url_kind"] == "mirrorlist" and cdn["scheme"] == "https"
    assert cdn["check"]["outcome"] == "answered"
    assert cdn["check"]["remote_date"] == cdn["date"]
    urls = sorted(load_inputs("al2_https_list")["http"])
    assert urls[1] == "https://cdn.amazonlinux.com/2/core/latest/x86_64/mirror.list"
    assert urls[0].endswith("/repodata/repomd.xml")


def test_key_examples():
    """E16: the vectors the server's spec reads from this file."""
    for example in CONTRACT["key_examples"]:
        canonical = dnf_state.canonical_source(example["source"])
        assert canonical == example["canonical"]
        material = "\0".join(("dnf", example["id"], canonical)).encode()
        assert hashlib.sha256(material).hexdigest() == example["key"]
    keys = {e["key"] for e in CONTRACT["key_examples"]}
    assert len(keys) == len(CONTRACT["key_examples"])
    al2 = by_id(SCENARIOS["al2"]["payload"])["amzn2-core"]["key"]
    assert al2 == CONTRACT["key_examples"][1]["key"]
    stock = by_id(SCENARIOS["centos7_stock"]["payload"])["base"]["key"]
    assert stock == CONTRACT["key_examples"][2]["key"]


def test_hash_covers_sources_never_ages(tmp_path):
    """E31: an age that only grew keeps the hash; a confirmation moves it."""
    name = "centos7_confirmed"
    stored = SCENARIOS[name]["payload"]
    with replayed(name, tmp_path / "later") as inputs, mock.patch.object(
        dnf_state, "_now", return_value=inputs["now"] + 600
    ):
        later = yum_state.collect(yum_state.RepositoryChecks(), run_checks=False)
    assert later["hash"] == stored["hash"]
    assert later["repositories"][0]["confirmed_age_s"] == (
        stored["repositories"][0]["confirmed_age_s"] + 600
    )
    with replayed(name, tmp_path / "moved") as inputs:
        cookie = os.path.join(
            str(tmp_path / "moved"), "var/cache/yum/x86_64/7/base/cachecookie"
        )
        st = os.stat(cookie)
        os.utime(cookie, (st.st_atime, st.st_mtime + 60))
        reconfirmed = yum_state.collect(yum_state.RepositoryChecks(), run_checks=False)
    assert reconfirmed["hash"] != stored["hash"]


def test_field_contract_covers_every_key():
    fields = CONTRACT["field_contract"]
    for scenario in SCENARIOS.values():
        payload = scenario["payload"]
        for key in payload:
            assert key in fields, key
        for row in payload["repositories"]:
            for key in row:
                assert key in fields["repositories"], key
    assert "subscription" in fields and "manager" in fields


def test_messages(monkeypatch):
    """What the worker posts, as the contract describes it."""
    messages = CONTRACT["messages"]
    monkeypatch.setattr(apt_state, "apt_available", lambda: False)
    payload = dict(SCENARIOS["centos7_vault"]["payload"])
    monkeypatch.setattr(yum_state, "collect", lambda checks, version: dict(payload))
    monkeypatch.setattr(dnf_state, "detect", lambda osr: ("yum", None))
    monkeypatch.setattr(yum_state, "choice", lambda osr: ("yum", 3))
    worker = package_state.PackageStateWorker(lambda message: {})
    worker.update({"yum": True}, False)
    assert worker.message({"yum": True}, False) == payload
    config = {"yum": True, "apt_state_hash": payload["hash"]}
    example = dict(messages["unchanged"]["example"], hash=payload["hash"])
    assert worker.message(config, False) == example
    for error in messages["error"]["examples"]:
        assert set(error) == {"status", "reason", "manager"}
        assert error["reason"] in messages["error"]["rule"]
        monkeypatch.setattr(
            yum_state, "collect", lambda checks, version, e=error: dict(e)
        )
        assert worker.message({"yum": True}, False) == error
    posted = []
    for reason in ("root", "not_found"):
        found = ("unavailable", {"manager": "yum", "reason": reason})
        monkeypatch.setattr(yum_state, "choice", lambda osr, found=found: found)
        fresh = package_state.PackageStateWorker(None)
        fresh.update({"yum": True, "dnf": True}, False)
        posted.append(fresh.message({"yum": True, "dnf": True}, False))
    assert posted == messages["unavailable"]["examples"]


def test_listing_argv_is_the_contract_s():
    """Y39: the Banner runs the same command."""
    command = (
        "yum -C -d 0 --setopt=usercache=0 '--setopt=*.skip_if_unavailable=1' "
        "repolist -v enabled"
    )
    assert f"`{command}`" in CONTRACT["listing"]
    assert shlex.split(command) == list(yum_state.LISTING_ARGV)


def test_contract_is_ascii():
    with open(CONTRACT_PATH, "rb") as f:
        f.read().decode("ascii")
