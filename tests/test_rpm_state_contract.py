"""Cross-repo rpm_state contract round-trip (DNF.3, fivenines_server#3246).

SHARED FIXTURE: fixtures/rpm_state_contract_payload.json, which the server
copies byte for byte (DNF.4). The agent repo is the source of truth; the two
copies change only in lockstep.

Each scenario's recorded inputs (fixtures/dnf_state/<scenario>/: the
commands' outputs by exact argv, the host files, the repository checks' HTTP
answers) are replayed through the real dnf reader, which must produce the
scenario's payload exactly; the messages the worker posts in the other cases
are produced here too, and the key examples recomputed.
"""

import hashlib
import sys
from unittest import mock

import pytest

from fivenines_agent import apt_state, dnf_state, package_state
from tests.dnf_state_replay import collect, load_contract, load_inputs, replayed

pytestmark = pytest.mark.skipif(
    sys.platform == "win32", reason="dnf_state reads Red Hat-family hosts"
)

CONTRACT = load_contract()
SCENARIOS = CONTRACT["scenarios"]


@pytest.mark.parametrize("name", sorted(SCENARIOS))
def test_scenario_round_trip(name, tmp_path):
    assert collect(name, tmp_path) == SCENARIOS[name]["payload"]


@pytest.mark.parametrize("name", sorted(SCENARIOS))
def test_scenario_runs_exactly_the_recorded_commands(name, tmp_path):
    seen = []
    collect(name, tmp_path, seen)
    recorded = load_inputs(name)["commands"]
    # A program the recording shows missing (systemctl in a container)
    # prints nothing: the reader stops asking it after its first failure.
    absent = {k.split(" ", 1)[0] for k, v in recorded.items() if v.get("missing")}
    assert {k for k in seen if k.split(" ", 1)[0] not in absent} == {
        k for k in recorded if k.split(" ", 1)[0] not in absent
    }
    assert {k.split(" ", 1)[0] for k in seen} >= absent
    assert load_inputs(name)["about"] == SCENARIOS[name]["about"]


# What a report says of the probes' repositories, whose ids no list holds.
MARKS = {
    "(fa88db3a)": "deadprobe",
    "(3d79feda)": "dnsprobe",
    "(a8230a61)": "nocacheprobe",
}


def by_id(payload):
    return {MARKS.get(r["id"], r["id"]): r for r in payload["repositories"]}


CONTAINERS = (
    "al2023",
    "alma9",
    "fedora",
    "oracle9",
    "rocky8",
    "rocky9",
    "stream10",
    "stream9",
    "ubi9",
)
MACHINES = ("al2023_vm", "rocky9_vm_pending", "rocky9_vm_rebooted")


def test_scenarios_cover_the_probed_systems():
    assert sorted(SCENARIOS) == sorted(CONTAINERS + MACHINES)
    versions = {n: s["payload"]["dnf_version"] for n, s in SCENARIOS.items()}
    assert versions.pop("fedora") == 5
    assert set(versions.values()) == {4}
    for name, scenario in SCENARIOS.items():
        payload = scenario["payload"]
        assert payload["manager"] == "dnf"
        assert ("subscription" in payload) is (name == "ubi9")
        assert ("release" in payload) is name.startswith("al2023")
    for name in CONTAINERS:
        payload = SCENARIOS[name]["payload"]
        repos = by_id(payload)
        # E20: a repository dnf skipped this read is listed, never loaded.
        for probe in ("deadprobe", "dnsprobe", "nocacheprobe"):
            assert repos[probe]["loaded"] is False, (name, probe)
            assert repos[probe]["has_metadata"] is False
        assert all(
            r["loaded"] for i, r in repos.items() if not i.endswith("probe")
        ), name
        # E13: a name holding a URL is replaced, by the host when the id is a mark.
        assert repos["dnsprobe"]["name"] == repos["dnsprobe"]["host"]
        # The first definition of a duplicated id wins.
        assert repos["deadprobe"]["name"] == "Probe dead repository (first definition)"
        # E14: the probes' failures, folded per repository.
        classes = {e["key"]: e["class"] for e in payload["repo_errors"]}
        assert classes[repos["deadprobe"]["key"]] == "http_404"
        assert classes[repos["dnsprobe"]["key"]] == "dns"
        assert all(e["refreshes"] >= 1 for e in payload["repo_errors"])
        # Containers: no systemd, no kernel of their own.
        assert payload["periodic"] is None
        assert payload["reboot"]["container"] == "docker"
        assert payload["reboot"]["kernel"] is None
    for name in MACHINES:
        payload = SCENARIOS[name]["payload"]
        assert all(r["loaded"] for r in payload["repositories"]), name
        assert payload["repo_errors"] == []
        assert payload["reboot"]["container"] is None
        assert payload["periodic"]["boot_age_s"] is not None
    assert SCENARIOS["ubi9"]["payload"]["subscription"] == {
        "manager_installed": True,
        "consumer_certificate": "absent",
        "plugin_enabled": True,
    }
    for name in ("al2023", "al2023_vm"):
        assert SCENARIOS[name]["payload"]["release"] == {
            "installed": "2023.12.20261217",
            "releasever": "2023.12.20261217",
        }
    fedora = SCENARIOS["fedora"]["payload"]
    assert {"pattern": "curl", "kind": "versionlock", "key": None} in fedora["excluded"]


def test_machine_scenarios_read_the_running_kernel():
    al2023 = SCENARIOS["al2023_vm"]["payload"]
    # E25: the owner's evr carries the epoch the release string lacks.
    assert al2023["reboot"]["kernel"]["owner"] == {
        "name": "kernel",
        "arch": "x86_64",
        "evr": "1:6.1.193-244.421.amzn2023",
    }
    assert al2023["periodic"]["timer_unit_file_state"] == "disabled"
    assert al2023["tz"] is None
    both = ["5.14.0-741.22.1.el9_9", "5.14.0-741.37.1.el9_9"]
    pending = SCENARIOS["rocky9_vm_pending"]["payload"]["reboot"]
    assert pending["required"] is True
    assert pending["pkgs"] == ["kernel"]
    assert pending["since_age_s"] is not None
    assert pending["kernel"]["owner"]["evr"] == both[0]
    # E2: unordered, the server orders them.
    assert sorted(pending["kernel"]["installed"]) == both
    rebooted = SCENARIOS["rocky9_vm_rebooted"]["payload"]
    assert rebooted["reboot"]["required"] is False
    assert rebooted["reboot"]["pkgs"] == []
    assert rebooted["reboot"]["kernel"]["owner"]["evr"] == both[1]
    assert sorted(rebooted["reboot"]["kernel"]["installed"]) == both
    assert rebooted["periodic"]["timer_unit_file_state"] == "enabled"
    assert rebooted["tz"] == "UTC"


def test_check_scenario():
    payload = SCENARIOS["stream10"]["payload"]
    assert payload["checks"]["enabled"] is True
    checks = {i: r["check"] for i, r in by_id(payload).items()}
    for repo_id in ("appstream", "baseos", "extras-common"):
        check = checks[repo_id]
        assert check["outcome"] == "answered"
        assert check["remote_date"] == check["compared_date"]
        assert check["compared_date"] == by_id(payload)[repo_id]["date"]
    assert checks["deadprobe"]["outcome"] == "http_error"
    assert checks["deadprobe"]["status"] == 404
    assert (checks["dnsprobe"]["outcome"], checks["dnsprobe"]["reason"]) == (
        "error",
        "dns",
    )
    for name, scenario in SCENARIOS.items():
        if name != "stream10":
            assert scenario["payload"]["checks"]["enabled"] is False
            assert all(r["check"] is None for r in scenario["payload"]["repositories"])


def test_key_examples():
    """E16: the vectors the server's spec reads from this file."""
    for example in CONTRACT["key_examples"]:
        canonical = dnf_state.canonical_source(example["source"])
        assert canonical == example["canonical"]
        material = "\0".join(("dnf", example["id"], canonical)).encode()
        assert hashlib.sha256(material).hexdigest() == example["key"]
        assert dnf_state.repository_key(example["id"], example["source"]) == (
            example["key"]
        )
    keys = {(e["id"], e["canonical"]): e["key"] for e in CONTRACT["key_examples"]}
    # http and https of one source, userinfo and a token, a default port:
    # one key each pair.
    assert len(keys) == len(CONTRACT["key_examples"]) - 3


def test_every_repository_key_is_its_source_hash():
    for scenario in SCENARIOS.values():
        for row in scenario["payload"]["repositories"]:
            assert len(row["key"]) == 64 and row["key"] == row["key"].lower()


def test_hash_covers_sources_never_ages(tmp_path):
    """E31: an age that only grew keeps the hash; a re-confirmation moves it."""
    name = "rocky9"
    stored = SCENARIOS[name]["payload"]
    with replayed(name, tmp_path / "later") as inputs, mock.patch.object(
        dnf_state, "_now", return_value=inputs["now"] + 600
    ):
        later = dnf_state.collect(dnf_state.RepositoryChecks(), 4, run_checks=False)
    assert later["hash"] == stored["hash"]
    assert later["repositories"][0]["confirmed_age_s"] == (
        stored["repositories"][0]["confirmed_age_s"] + 600
    )
    with replayed(name, tmp_path / "moved") as inputs:
        real = dnf_state._dnf4_expire

        def moved(raw):
            expire, confirmed = real(raw)
            return expire, None if confirmed is None else confirmed + 60

        with mock.patch.object(dnf_state, "_dnf4_expire", moved):
            reconfirmed = dnf_state.collect(
                dnf_state.RepositoryChecks(), 4, run_checks=False
            )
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
            if row["check"] is not None:
                for key in row["check"]:
                    assert key in fields["repositories[].check"], key
        for row in payload["repo_errors"]:
            for key in row:
                assert key in fields["repo_errors"], key
        for key in payload["reboot"]:
            assert key in fields["reboot"], key
        for key in payload["truncated"]:
            assert key in fields["truncated"], key
    for key in ("periodic", "subscription", "release", "manager", "dnf_version"):
        assert key in fields
    for key in dnf_state._periodic.__code__.co_consts:
        if isinstance(key, str) and key.endswith(("_s", "_state", "_result")):
            assert key in fields["periodic"], key
    assert "upgrade.truncated.advisories" in fields
    assert "floor" in fields["upgrade.truncated.advisories"]
    assert "6,000,000" in CONTRACT["body_budget"]


def test_messages(monkeypatch):
    """What the worker posts, as the contract describes it."""
    messages = CONTRACT["messages"]
    monkeypatch.setattr(apt_state, "apt_available", lambda: False)
    payload = dict(SCENARIOS["rocky9"]["payload"])
    monkeypatch.setattr(dnf_state, "collect", lambda checks, version: dict(payload))
    monkeypatch.setattr(dnf_state, "detect", lambda osr: ("dnf", 4))
    worker = package_state.PackageStateWorker(lambda message: {})
    worker.update({"dnf": True}, False)
    assert worker.message({"dnf": True}, False) == payload
    config = {"dnf": True, "apt_state_hash": payload["hash"]}
    unchanged = worker.message(config, False)
    example = dict(messages["unchanged"]["example"], hash=payload["hash"])
    assert unchanged == example
    for error in messages["error"]["examples"]:
        assert set(error) == {"status", "reason", "manager", "dnf_version"}
        assert error["reason"] in messages["error"]["rule"]
    posted = []
    for found, config in (
        (("dnf", 4), {"apt": True}),
        (("yum", None), {"dnf": True}),
        (("dnf", None), {"dnf": True}),
    ):
        monkeypatch.setattr(dnf_state, "detect", lambda osr, found=found: found)
        fresh = package_state.PackageStateWorker(None)
        fresh.update(config, False)
        posted.append(fresh.message(config, False))
    assert posted == messages["unavailable"]["examples"]


def test_contract_is_ascii():
    with open("tests/fixtures/rpm_state_contract_payload.json", "rb") as f:
        f.read().decode("ascii")


def test_a_repository_cut_truncates_what_is_read_per_repository(tmp_path):
    """Past the repository cap, repo_errors and excluded only cover the
    repositories shown: both read truncated (write rows, prune nothing),
    unless they are null, which already says unknown."""
    with mock.patch.object(dnf_state, "MAX_REPOSITORIES", 1):
        payload = collect("rocky9", tmp_path / "cut")
        assert len(payload["repositories"]) == 1
        assert payload["truncated"] == {
            "repositories": True,
            "repo_errors": True,
            "excluded": True,
            "reboot_pkgs": False,
        }
        with mock.patch.object(
            dnf_state, "_repo_errors", return_value=(None, False)
        ), mock.patch.object(dnf_state, "_excluded", return_value=(None, False)):
            payload = collect("rocky9", tmp_path / "unknown")
    assert payload["repo_errors"] is None and payload["excluded"] is None
    assert payload["truncated"]["repo_errors"] is False
    assert payload["truncated"]["excluded"] is False
    assert collect("rocky9", tmp_path / "whole")["truncated"]["repo_errors"] is False


def test_a_repository_file_dnf_4_could_not_read_truncates(tmp_path):
    """dnf 4 leaves out, silently, a .repo file the agent's user cannot read
    (probe/DNF.3-warnings): the list may be short, so it reads truncated."""
    with mock.patch.object(dnf_state, "_unread_repo_files", return_value=True):
        payload = collect("rocky9", tmp_path)
    assert payload["repositories"] == SCENARIOS["rocky9"]["payload"]["repositories"]
    assert payload["truncated"]["repositories"] is True
    assert payload["truncated"]["repo_errors"] is True
    assert payload["truncated"]["excluded"] is True


def test_a_stderr_line_the_agent_does_not_know_truncates(tmp_path):
    """dnf 4 skips a .repo file it cannot parse with a warning: a stderr line
    the agent does not know may be that, so the list may be short and reads
    truncated (write rows, prune nothing)."""
    parse = dnf_state.parse_dnf4_stderr
    with mock.patch.object(
        dnf_state,
        "parse_dnf4_stderr",
        side_effect=lambda stderr: (parse(stderr)[0], True),
    ):
        payload = collect("rocky9", tmp_path)
    assert {r["loaded"] for r in payload["repositories"]} == {False}
    assert payload["truncated"]["repositories"] is True
    assert payload["truncated"]["repo_errors"] is True
    assert payload["truncated"]["excluded"] is True
