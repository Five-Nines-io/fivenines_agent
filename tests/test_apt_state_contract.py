"""Cross-repo apt_state contract round-trip (agent #347, APT.1).

SHARED FIXTURE: fixtures/apt_state_contract_payload.json, which the server
copies byte for byte (APT.2). The agent repo is the source of truth; the two
copies change only in lockstep.

Each scenario's recorded inputs (fixtures/apt_state/<scenario>/: apt-get
indextargets in both forms, the release files, the other commands' outputs,
the host files and the repository checks' HTTP answers) are replayed through
the real collector, which must produce the scenario's payload exactly; the
messages the worker posts in the other cases are produced here too.
"""

import hashlib
import os
import sys
from itertools import count
from unittest import mock

import pytest

from fivenines_agent import apt_state, dpkg_events
from tests.apt_state_replay import collect, load_contract, replayed

# apt_state reads a Debian-family host (apt, dpkg, /proc/locks, os.uname,
# device numbers): on Windows the agent only ever posts {status:
# "unavailable"} (no apt-get), covered by tests/test_agent_apt_state.py.
pytestmark = pytest.mark.skipif(
    sys.platform == "win32", reason="apt_state reads Debian-family hosts"
)

CONTRACT = load_contract()
SCENARIOS = CONTRACT["scenarios"]


@pytest.mark.parametrize("name", sorted(SCENARIOS))
def test_scenario_round_trip(name, tmp_path):
    assert collect(name, tmp_path) == SCENARIOS[name]["payload"]


def test_scenarios_cover_the_flagship_cases():
    assert sorted(SCENARIOS) == [
        "debian_bookworm",
        "dpkg_dst_rotation",
        "never_updated_checks_off",
        "pve_bookworm",
        "pve_no_subscription",
        "ubuntu_noble",
        "ubuntu_noble_phasing",
    ]
    pve = SCENARIOS["pve_no_subscription"]["payload"]
    hosts = {t["host"] for t in pve["targets_without_index"]}
    assert hosts == {"enterprise.proxmox.com"}
    assert "enterprise.proxmox.com" not in {s["host"] for s in pve["suites"]}
    assert pve["unreadable_sources"] == 1
    assert len(pve["journal_errors"]) == 2
    ubuntu = SCENARIOS["ubuntu_noble"]["payload"]
    outcomes = {s["check"]["outcome"] for s in ubuntu["suites"]}
    assert outcomes == {"not_modified", "modified", "rejected", "error", "skipped"}
    assert "journal_errors" not in ubuntu
    never = SCENARIOS["never_updated_checks_off"]["payload"]
    assert never["suites"] == []
    assert never["checks"]["enabled"] is False
    # Step 2: nothing pending is unknown, never an empty plan.
    assert never["upgrade"] is None
    assert never["policy"]["rows"]


def test_step3_flagship_case():
    """dpkg_dst_rotation: rotated files (.1 and .2.gz) read in order, the
    repeated hour of a DST fall-back read in order, nothing older than 7
    days, dpkg's `upgrade` split into downgrade and reinstall, a transaction
    per apt run, and the line being written left for the next read."""
    events = SCENARIOS["dpkg_dst_rotation"]["payload"]["dpkg_events"]
    assert [(e["time"], e["action"], e["name"]) for e in events] == [
        ("2026-10-19T13:29:59Z", "install", "jq"),
        ("2026-10-19T13:30:00Z", "install", "libjq1"),
        ("2026-10-25T00:50:11Z", "upgrade", "tzdata"),
        # 02:10 CET, the second 02:10 of the night: after tzdata, not before.
        ("2026-10-25T01:10:06Z", "install", "htop"),
        ("2026-10-26T08:15:01Z", "downgrade", "curl"),
        ("2026-10-26T08:15:02Z", "reinstall", "nano"),
        ("2026-10-26T08:20:00Z", "remove", "htop"),
        ("2026-10-26T08:20:01Z", "purge", "htop"),
    ]
    assert [e["transaction"] for e in events] == [
        "2026-10-19T13:29:58Z",
        "2026-10-19T13:29:58Z",
        "2026-10-25T00:50:10Z",
        "2026-10-25T01:10:05Z",
        "2026-10-26T08:15:00Z",
        "2026-10-26T08:15:00Z",
        "2026-10-26T08:20:00Z",
        "2026-10-26T08:20:00Z",
    ]
    assert len({e["key"] for e in events}) == len(events)
    for name, scenario in SCENARIOS.items():
        if name != "dpkg_dst_rotation":
            assert scenario["payload"]["dpkg_events"] == []
        assert scenario["payload"]["truncated"]["dpkg_events"] is False


def test_dpkg_event_key_examples():
    for example in CONTRACT["dpkg_events_contract"]["key_examples"]:
        fields = example["key_string"].split("\n")
        assert len(fields) == 5
        assert dpkg_events.event_key(*fields) == example["key"]
    keys = {e["key"] for e in SCENARIOS["dpkg_dst_rotation"]["payload"]["dpkg_events"]}
    examples = CONTRACT["dpkg_events_contract"]["key_examples"]
    assert {e["key"] for e in examples} < keys


def test_dpkg_event_keys_read_the_time_as_logged():
    """The key hashes dpkg.log's local timestamp, not the shipped UTC time."""
    contract = CONTRACT["dpkg_events_contract"]
    events = SCENARIOS["dpkg_dst_rotation"]["payload"]["dpkg_events"]
    by_key = {e["key"]: e for e in events}
    for example in contract["key_examples"]:
        logged = example["key_string"].split("\n")[0]
        assert logged != by_key[example["key"]]["time"]
    htop = contract["key_examples"][0]
    assert htop["key_string"].startswith("2026-10-25 02:10:06\n")
    assert by_key[htop["key"]]["time"] == "2026-10-25T01:10:06Z"


@pytest.mark.parametrize("unchanged", [False, True])
def test_dpkg_cursor_moves_only_on_the_acknowledgment(tmp_path, unchanged):
    """The answers the contract lists: only the acknowledgment moves the
    cursor; anything else sends the same events again. With the payload's
    hash already stored (unchanged), the full payload still goes while its
    events are pending: never the unchanged ping."""
    ack = CONTRACT["dpkg_events_contract"]["ack"]
    payload = SCENARIOS["dpkg_dst_rotation"]["payload"]
    config = {"apt_state_hash": payload["hash"]} if unchanged else {}
    answers = list(ack["not_acknowledged"]) + [ack["acknowledged"]]
    sent = []

    def send(message):
        sent.append(message)
        return answers.pop(0)

    worker = apt_state.AptStateWorker(send)
    worker.update({"apt": True}, False)
    with replayed("dpkg_dst_rotation", tmp_path), mock.patch.object(
        apt_state, "apt_available", return_value=True
    ), mock.patch.object(apt_state, "checks_enabled", return_value=False):
        for _ in range(len(ack["not_acknowledged"])):
            assert worker.cycle(config, False) is True
            assert not os.path.exists(worker._dpkg_log.cursor_path)
        worker.cycle(config, False)
        assert os.path.exists(worker._dpkg_log.cursor_path)
        # Acknowledged: the next read has nothing new.
        assert worker._dpkg_log.read(
            apt_state._now(),
            apt_state._path(apt_state.DPKG_LOG),
            apt_state._path(apt_state.LOCALTIME),
        ) == ([], False)
    assert len(sent) == len(ack["not_acknowledged"]) + 1
    assert all(m["dpkg_events"] == payload["dpkg_events"] for m in sent)
    assert all(m["hash"] == payload["hash"] for m in sent)


def test_history_log_is_never_read(tmp_path):
    """The scenario's history.log names a user and a command line: neither
    may ship, and the file is never opened."""
    opened = []
    real_open = open

    def tracking_open(path, *args, **kwargs):
        mode = args[0] if args else kwargs.get("mode", "r")
        if "w" not in mode:
            # Reads only: the replay itself writes the scenario's files.
            opened.append(str(path))
        return real_open(path, *args, **kwargs)

    real_os_open = os.open

    def tracking_os_open(path, flags, *args, **kwargs):
        if not flags & (os.O_WRONLY | os.O_RDWR):
            opened.append(str(path))
        return real_os_open(path, flags, *args, **kwargs)

    with mock.patch("builtins.open", tracking_open), mock.patch.object(
        os, "open", tracking_os_open
    ):
        payload = collect("dpkg_dst_rotation", tmp_path)
    assert payload == SCENARIOS["dpkg_dst_rotation"]["payload"]
    assert any(p.endswith("var/log/dpkg.log.1") for p in opened)
    assert not any("history.log" in p for p in opened)
    for text in _strings(payload):
        assert "alice" not in text
        assert "Commandline" not in text


def _pending(name):
    upgrade = SCENARIOS[name]["payload"]["upgrade"]
    return {
        part: {(r["name"], r["arch"]): r for r in upgrade[part]}
        for part in ("install", "kept_back", "phasing")
    }


def _rows(name):
    policy = SCENARIOS[name]["payload"]["policy"]
    return {(r["name"], r["arch"]): r for r in policy["rows"]}


def test_step2_flagship_cases():
    debian = _pending("debian_bookworm")
    security = {
        s["key"]
        for s in SCENARIOS["debian_bookworm"]["payload"]["suites"]
        if s["dist"] == "bookworm-security"
    }
    assert {tuple(r["keys"]) for r in debian["install"].values()} == {tuple(security)}
    # The held package is kept back, its siblings upgrade.
    assert list(debian["kept_back"]) == [("libpam0g", "amd64")]
    assert ("libpam-modules", "amd64") in debian["install"]
    assert ("zlib1g", "i386") in _rows("debian_bookworm")
    phasing = _pending("ubuntu_noble_phasing")
    assert set(phasing["phasing"]) == {("nftables", "amd64"), ("libnftables1", "amd64")}
    assert not set(phasing["phasing"]) & set(phasing["install"])
    nft = _rows("ubuntu_noble_phasing")[("nftables", "amd64")]
    assert [v["phased"] for v in nft["versions"]] == [30, None]
    assert len(phasing["install"][("tzdata", "amd64")]["keys"]) == 2
    pve = _pending("pve_bookworm")
    assert set(pve["kept_back"]) == {("libpam0g", "amd64"), ("pve-i18n", "amd64")}
    # No version is offered by the suite apt never fetched (401).
    enterprise = {
        t["key"] for t in SCENARIOS["pve_bookworm"]["payload"]["targets_without_index"]
    }
    for row in _rows("pve_bookworm").values():
        for version in row["versions"]:
            assert not enterprise & set(version["keys"])
    new = _pending("pve_no_subscription")["install"]
    assert new[("proxmox-kernel-6.8.12-43-pve-signed", "amd64")]["from"] is None


@pytest.mark.parametrize("name", sorted(SCENARIOS))
def test_step2_keys_are_suites(name):
    """Every key policy and upgrade name is a suite the payload lists."""
    payload = SCENARIOS[name]["payload"]
    suites = {s["key"] for s in payload["suites"]}
    for row in payload["policy"]["rows"]:
        for version in row["versions"]:
            assert set(version["keys"]) <= suites
    for row in (payload["upgrade"] or {}).get("install", []):
        assert set(row["keys"]) <= suites


@pytest.mark.parametrize("name", sorted(SCENARIOS))
def test_step2_section_hashes(name):
    payload = SCENARIOS[name]["payload"]
    for section in ("policy", "upgrade"):
        if payload[section] is None:
            continue
        content = dict(payload[section])
        digest = content.pop("hash")
        assert apt_state.section_hash(content) == digest


def _strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for k, v in value.items():
            yield k
            yield from _strings(v)
    elif isinstance(value, list):
        for v in value:
            yield from _strings(v)


@pytest.mark.parametrize("name", sorted(SCENARIOS))
def test_payload_never_carries_a_url_credential_or_path(name):
    """The recorded inputs carry a user:password URI and a ?token query apt
    printed back; none of it, nor any URL or list file name, may ship."""
    for text in _strings(SCENARIOS[name]["payload"]):
        assert "://" not in text
        assert "@" not in text
        assert "s3cret" not in text
        assert "/var/lib" not in text
        assert "/etc/apt" not in text


@pytest.mark.parametrize("name", sorted(SCENARIOS))
def test_hash_is_the_documented_one(name, tmp_path):
    payload = dict(SCENARIOS[name]["payload"])
    digest = payload.pop("hash")
    assert len(digest) == 64
    # Ages excluded: changing one keeps the hash.
    with mock.patch.object(
        apt_state, "payload_hash", wraps=apt_state.payload_hash
    ) as wrapped, replayed(name, tmp_path) as inputs:
        apt_state.collect_apt_state(
            apt_state.RepositoryChecks(),
            inputs["journal_readable"],
            sleep=lambda _s: False,
            run_checks=inputs["checks_enabled"],
        )
    shipped, identities = wrapped.call_args[0]
    assert apt_state.payload_hash(shipped, identities) == digest
    aged = dict(shipped)
    aged["reboot"] = dict(aged["reboot"], required_age_s=123456789)
    assert apt_state.payload_hash(aged, identities) == digest


def test_key_examples():
    for example in CONTRACT["key_examples"]:
        assert (
            hashlib.sha256(example["key_string"].encode()).hexdigest() == example["key"]
        )
    uris = {
        "deb.debian.org/debian/dists/bookworm": (
            "https://deb.debian.org/debian/",
            "dists/bookworm/",
        ),
        "deb.debian.org/debian/dists/bookworm-updates": (
            "http://deb.debian.org/debian",
            "/dists/bookworm-updates/",
        ),
        "security.debian.org/debian-security/dists/bookworm-security": (
            "http://security.debian.org/debian-security/",
            "dists/bookworm-security/",
        ),
        "download.proxmox.com/debian/pve/dists/bookworm": (
            "http://download.proxmox.com/debian/pve/",
            "dists/bookworm/",
        ),
        "enterprise.proxmox.com/debian/pve/dists/bookworm": (
            "https://enterprise.proxmox.com/debian/pve/",
            "dists/bookworm/",
        ),
        "archive.ubuntu.com/ubuntu/dists/noble-updates": (
            "http://archive.ubuntu.com/ubuntu/",
            "dists/noble-updates/",
        ),
        "repo.example.com:8443/debian/dists/bookworm": (
            "https://user:pass@repo.example.com:8443/debian?token=abc/",
            "dists/bookworm/",
        ),
        "[2001:db8::1]:8080/debian/dists/bookworm": (
            "http://[2001:db8::1]:8080/debian/",
            "dists/bookworm/",
        ),
        "packages.example.net/flat": ("https://packages.example.net/flat/", "./"),
        "mirror+file:/etc/apt/mirrors/debian.list/dists/bookworm": (
            "mirror+file:/etc/apt/mirrors/debian.list/",
            "dists/bookworm/",
        ),
    }
    examples = {e["key_string"]: e["key"] for e in CONTRACT["key_examples"]}
    assert set(examples) == set(uris)
    for key_string, (repo, suite) in uris.items():
        identity = apt_state.repository_identity(repo, repo + suite)
        assert identity.key_string == key_string
        assert identity.key == examples[key_string]


def test_scenario_keys_are_documented_examples():
    pve = SCENARIOS["pve_no_subscription"]["payload"]
    examples = {e["key"] for e in CONTRACT["key_examples"]}
    assert {s["key"] for s in pve["suites"]} < examples
    assert {t["key"] for t in pve["targets_without_index"]} < examples


def test_field_contract_names_every_payload_key():
    fields = CONTRACT["field_contract"]
    for scenario in SCENARIOS.values():
        for key in scenario["payload"]:
            assert key in fields, key


def test_unchanged_message(tmp_path):
    payload = SCENARIOS["pve_no_subscription"]["payload"]
    example = CONTRACT["messages"]["unchanged"]["example"]
    assert example == {"hash": payload["hash"], "unchanged": True}
    worker = apt_state.AptStateWorker(lambda m: {})
    worker.update({"apt": True}, True)
    with replayed("pve_no_subscription", tmp_path), mock.patch.object(
        apt_state, "apt_available", return_value=True
    ), mock.patch.object(apt_state, "checks_enabled", return_value=True):
        config = {
            "apt_state_hash": payload["hash"],
            "apt_policy_hash": payload["policy"]["hash"],
            "apt_upgrade_hash": payload["upgrade"]["hash"],
        }
        assert worker.message(config, True) == example
        # A section stored under another hash brings the payload back whole.
        config["apt_upgrade_hash"] = "stored-before"
        message = worker.message(config, True)
    assert message["upgrade"] == payload["upgrade"]


def test_section_unchanged_message(tmp_path):
    payload = SCENARIOS["pve_no_subscription"]["payload"]
    example = CONTRACT["messages"]["section_unchanged"]["example"]
    assert example == {"hash": payload["policy"]["hash"], "unchanged": True}
    worker = apt_state.AptStateWorker(lambda m: {})
    worker.update({"apt": True}, True)
    config = {"apt_policy_hash": example["hash"], "apt_upgrade_hash": "stale"}
    with replayed("pve_no_subscription", tmp_path), mock.patch.object(
        apt_state, "apt_available", return_value=True
    ), mock.patch.object(apt_state, "checks_enabled", return_value=True):
        message = worker.message(config, True)
    assert message == dict(payload, policy=example)
    # The message keeps the full payload's hash.
    assert message["hash"] == payload["hash"]


def test_unavailable_message():
    worker = apt_state.AptStateWorker(lambda m: {})
    with mock.patch.object(apt_state, "apt_available", return_value=False):
        assert (
            worker.message({"apt": True}, True)
            == CONTRACT["messages"]["unavailable"]["example"]
        )


def _error(name, root, tweak):
    with replayed(name, root):
        tweak(root)
        return apt_state.collect_apt_state(
            apt_state.RepositoryChecks(), True, sleep=lambda _s: False, run_checks=False
        )


def test_error_messages(tmp_path):
    examples = CONTRACT["messages"]["error"]["examples"]
    reasons = {e["reason"] for e in examples}
    assert reasons == {
        "busy",
        "locked",
        "dpkg_interrupted",
        "timeout",
        "apt_failed",
        "dpkg_failed",
        "command_failed",
    }

    def interrupted(root):
        open(os.path.join(str(root), "var/lib/dpkg/updates/0002"), "w").close()

    def held_lock(root):
        st = os.stat(os.path.join(str(root), "var/lib/dpkg/lock-frontend"))
        with open(os.path.join(str(root), "proc/locks"), "w") as f:
            f.write(
                "1: POSIX  ADVISORY  WRITE 4242 %02x:%02x:%d 0 EOF\n"
                % (os.major(st.st_dev), os.minor(st.st_dev), st.st_ino)
            )

    def moving(_root):
        ticks = count()
        mock.patch.object(
            apt_state, "_snapshot", lambda lists, status: next(ticks)
        ).start()

    try:
        got = [
            _error("pve_no_subscription", tmp_path / "a", interrupted),
            _error("pve_no_subscription", tmp_path / "b", held_lock),
            _error("pve_no_subscription", tmp_path / "c", moving),
        ]
    finally:
        mock.patch.stopall()
    assert got == [
        {"status": "error", "reason": "dpkg_interrupted"},
        {"status": "error", "reason": "locked"},
        {"status": "error", "reason": "busy"},
    ]
    for message in got:
        assert message in examples
