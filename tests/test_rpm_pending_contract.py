"""Cross-repo rpm step 2 contract round-trip (DNF.5, fivenines_server#3246).

SHARED FIXTURE: fixtures/rpm_pending_contract_payload.json, which the server
copies byte for byte (DNF.6). The agent repo is the source of truth; the two
copies change only in lockstep.

Each scenario's recorded inputs (fixtures/dnf_state/<scenario>/) are replayed
through the real dnf reader with `dnf_pending` on, which must produce the
scenario's payload exactly; the step 2 replays the contract does not carry
are checked against the expected payload beside their inputs. The gate (G1)
is checked on the same recordings: without the key, not one step 2 command
runs and neither section is sent.
"""

import json
import os
import sys
from collections import Counter
from unittest import mock

import pytest

from fivenines_agent import apt_state, dnf_state, package_state, yum_state
from tests.dnf_state_replay import FIXTURE_DIR, collect, load_inputs, replayed

pytestmark = pytest.mark.skipif(
    sys.platform == "win32", reason="dnf_state reads Red Hat-family hosts"
)

CONTRACT_PATH = os.path.join(
    os.path.dirname(__file__), "fixtures", "rpm_pending_contract_payload.json"
)
with open(CONTRACT_PATH) as f:
    CONTRACT = json.load(f)
SCENARIOS = CONTRACT["scenarios"]

SYSTEMS = (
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
RECORDED = tuple(s + "_step2" + r for s in SYSTEMS for r in ("", "_clean"))
DERIVED = (
    "rocky9_step2_advisories_failed",
    "rocky9_step2_budget",
    "rocky9_step2_check_update_failed",
)
OUTSIDE = tuple(n for n in RECORDED if n not in SCENARIOS)
Q4 = "dnf -C -q --setopt=skip_if_unavailable=True"
# The reads a derived scenario's change leaves unrun.
NOT_RUN = {
    "rocky9_step2_check_update_failed": {
        f"{Q4} --setopt=autocheck_running_kernel=False check-update"
        " --disableexcludes=all --disableplugin=versionlock",
        f"{Q4} updateinfo list --updates",
        f"{Q4} updateinfo list --updates --disableexcludes=all"
        " --disableplugin=versionlock",
    },
}


def is_step2(argv):
    """A step 2 command: check-update/upgrade, the advisory reads, the
    extras and obsoletes lists (rpm -qa is step 1's, reused)."""
    words = argv.split()
    return any(
        w in words for w in ("check-update", "check-upgrade", "updateinfo", "advisory")
    ) or ("list" in words and ("--extras" in words or "--obsoletes" in words))


def expected(name):
    if name in SCENARIOS:
        return SCENARIOS[name]["payload"]
    with open(os.path.join(FIXTURE_DIR, name, "expected.json")) as f:
        return json.load(f)


def test_scenarios_cover_the_probed_systems():
    assert sorted(SCENARIOS) == sorted(
        [n for n in RECORDED if n.split("_step2")[0] in CONTRACT_SYSTEMS]
        + list(DERIVED)
    )
    on_disk = {
        n for n in os.listdir(FIXTURE_DIR) if "_step2" in n and not n.startswith(".")
    }
    assert on_disk == set(RECORDED) | set(DERIVED)
    for name in OUTSIDE:
        assert os.path.exists(os.path.join(FIXTURE_DIR, name, "expected.json"))


# One per dnf generation: 4.7 (EL8), 4.14 (EL9 and AL2023), 4.20, dnf5.
CONTRACT_SYSTEMS = ("al2023", "fedora", "rocky8", "rocky9", "stream10")


@pytest.mark.parametrize("name", sorted(RECORDED + DERIVED))
def test_scenario_round_trip(name, tmp_path):
    assert collect(name, tmp_path) == expected(name)


@pytest.mark.parametrize("name", sorted(RECORDED + DERIVED))
def test_scenario_runs_exactly_the_recorded_commands(name, tmp_path):
    seen = []
    collect(name, tmp_path, seen)
    recorded = set(load_inputs(name)["commands"]) - NOT_RUN.get(name, set())
    # Each command once: no read is repeated.
    assert len(seen) == len(set(seen))
    assert set(seen) == recorded
    if name in SCENARIOS:
        assert load_inputs(name)["about"] == SCENARIOS[name]["about"]


@pytest.mark.parametrize("name", RECORDED)
def test_without_the_key_no_step_2_command_runs(name, tmp_path):
    """G1 on every step 2 recording: without `dnf_pending` the reader runs
    the recording's commands minus every step 2 one, and sends neither
    section."""
    seen = []
    with replayed(name, tmp_path, seen) as inputs:
        payload = dnf_state.collect(
            dnf_state.RepositoryChecks(),
            inputs["version"],
            run_checks=inputs["checks_enabled"],
        )
    recorded = load_inputs(name)["commands"]
    # check-update or check-upgrade, its advisories, the extras, and the
    # two lifted reads (dnf5: the plain and the lifted obsoletes too).
    assert len([k for k in recorded if is_step2(k)]) == (
        7 if name.startswith("fedora") else 5
    )
    assert set(seen) == {k for k in recorded if not is_step2(k)}
    assert not any(is_step2(k) for k in seen)
    assert "upgrade" not in payload and "policy" not in payload
    full = expected(name)
    # Step 1 is the same read either way, apart from the payload hash, which
    # covers the two sections.
    step1 = {k: v for k, v in full.items() if k not in ("upgrade", "policy", "hash")}
    assert {k: v for k, v in payload.items() if k != "hash"} == step1


def test_the_recordings_show_every_edge_the_contract_names():
    rocky9 = SCENARIOS["rocky9_step2_clean"]["payload"]
    upgrade, policy = rocky9["upgrade"], rocky9["policy"]
    assert upgrade["complete"] is True and policy["complete"] is True
    withheld = {r["name"]: r["withheld_by"] for r in upgrade["excluded"]}
    assert withheld == {
        "fivenines-probe-both": "unknown",
        "fivenines-probe-excluded": "exclude",
        "fivenines-probe-locked": "versionlock",
    }
    rows = {r["name"]: r for r in policy["rows"]}
    kernel = rows["fivenines-probe-kernel"]
    assert kernel["installed_all"] == ["1.0-1", "2.0-1"]
    assert kernel["installed"] == "2.0-1" and kernel["candidate"] == "3.0-1"
    assert rows["fivenines-probe-extra"]["no_repository"] is True
    assert rows["fivenines-probe-extra"]["candidate"] is None
    assert rows["fivenines-probe-epoch"]["candidate"] == "2:2.0-1"
    assert "gpg-pubkey" not in rows
    install = {r["name"]: r for r in upgrade["install"]}
    assert install["fivenines-probe-kernel"]["from"] == "2.0-1"
    assert [a["id"] for a in install[LONG]["advisories"]] == [
        "PROBE-2026:0001",
        "PROBE-2026:0002",
    ]
    for name in RECORDED:
        payload = expected(name)
        clean = name.endswith("_clean")
        # The full round's skipped repositories cut both sections.
        assert payload["upgrade"]["complete"] is clean, name
        assert payload["policy"]["complete"] is clean, name
        assert all(("no_repository" in r) is clean for r in payload["policy"]["rows"])
    rocky8 = SCENARIOS["rocky8_step2"]["payload"]["upgrade"]
    assert rocky8["truncated"]["advisories"] is True
    assert max(len(r["advisories"]) for r in rocky8["install"]) == 8
    fedora = SCENARIOS["fedora_step2_clean"]["payload"]
    locked = {r["name"]: r for r in fedora["policy"]["rows"]}["fivenines-probe-locked"]
    # Ruling 3: dnf5 lists a locked package as extra: unknown, never true.
    assert locked["no_repository"] is None and locked["candidate"] is None
    withheld = {r["name"]: r["withheld_by"] for r in fedora["upgrade"]["excluded"]}
    assert withheld["fivenines-probe-both"] == "exclude"
    epoch = {r["name"]: r for r in fedora["upgrade"]["install"]}[
        "fivenines-probe-epoch"
    ]
    assert epoch["advisories"][0]["severity"] == "Moderate"


LONG = "fivenines-probe-a-package-name-long-enough-to-wrap-the-columns"


def test_the_derived_scenarios():
    base = SCENARIOS["rocky9_step2_clean"]["payload"]
    failed = SCENARIOS["rocky9_step2_check_update_failed"]["payload"]
    assert failed["upgrade"] is None
    assert all(r["candidate"] is None for r in failed["policy"]["rows"])
    assert failed["repositories"] == base["repositories"]
    advisories = SCENARIOS["rocky9_step2_advisories_failed"]["payload"]["upgrade"]
    assert advisories["complete"] is True
    assert all(r["advisories"] is None for r in advisories["install"])
    assert advisories["excluded"] == base["upgrade"]["excluded"]
    cut = SCENARIOS["rocky9_step2_budget"]["payload"]
    assert cut["upgrade"]["truncated"]["advisories"] is True
    assert all(len(r["advisories"]) <= 1 for r in cut["upgrade"]["install"])
    assert cut["policy"]["truncated"] is True
    assert cut["policy"]["rows"] == base["policy"]["rows"][: len(cut["policy"]["rows"])]
    body = {k: v for k, v in cut.items() if k != "hash"}
    for name in ("upgrade", "policy"):
        body[name] = {k: v for k, v in cut[name].items() if k != "hash"}
    assert dnf_state._body_size(body) <= 30000
    assert load_inputs("rocky9_step2_budget")["budget"] == 30000


@pytest.mark.parametrize("name", sorted(RECORDED + DERIVED))
def test_section_hashes(name):
    payload = expected(name)
    for section in apt_state.SECTIONS:
        value = payload[section]
        if value is not None:
            assert value["hash"] == apt_state.section_hash(
                {k: v for k, v in value.items() if k != "hash"}
            )


def test_messages(monkeypatch):
    """The full message, a section sent unchanged, and the unchanged
    message, as the worker posts them under `dnf_pending`."""
    payload = SCENARIOS["rocky9_step2_clean"]["payload"]
    example = CONTRACT["messages"]["section_unchanged"]["example"]
    assert example == {"hash": payload["policy"]["hash"], "unchanged": True}
    monkeypatch.setattr(apt_state, "apt_available", lambda: False)
    monkeypatch.setattr(dnf_state, "detect", lambda osr: ("dnf", 4))
    asked = []

    def read(checks, version, pending=False, **_kwargs):
        asked.append(pending)
        return json.loads(json.dumps(payload))

    monkeypatch.setattr(dnf_state, "collect", read)
    worker = package_state.PackageStateWorker(lambda message: {})
    config = {"dnf": True, "dnf_pending": True}
    worker.update(config, False)
    assert worker.message(dict(config), False) == payload
    stored = dict(
        config,
        apt_state_hash=payload["hash"],
        apt_policy_hash=payload["policy"]["hash"],
        apt_upgrade_hash="stored-before",
    )
    message = worker.message(stored, False)
    assert message == dict(payload, policy=example)
    stored["apt_upgrade_hash"] = payload["upgrade"]["hash"]
    assert worker.message(stored, False) == {
        "hash": payload["hash"],
        "unchanged": True,
        "manager": "dnf",
        "dnf_version": 4,
    }
    assert asked == [True, True, True]
    # Without the key the reader is asked for step 1 alone.
    worker.message({"dnf": True}, False)
    assert asked[-1] is False


def test_a_yum_host_never_reads_a_pending_list(monkeypatch):
    """Y46: whatever the server sends, the yum reader is called as before."""
    monkeypatch.setattr(apt_state, "apt_available", lambda: False)
    monkeypatch.setattr(dnf_state, "detect", lambda osr: ("yum", None))
    monkeypatch.setattr(yum_state, "choice", lambda osr: ("yum", 3))
    calls = []

    def read(checks, version, **kwargs):
        calls.append(kwargs)
        return {"status": "ok", "hash": "h", "manager": "yum"}

    monkeypatch.setattr(yum_state, "collect", read)
    worker = package_state.PackageStateWorker(lambda message: {})
    config = {"yum": True, "dnf": True, "dnf_pending": True}
    worker.update(config, False)
    worker.message(config, False)
    assert calls == [{}]


def test_contract_text():
    with open(CONTRACT_PATH, "rb") as f:
        raw = f.read()
    raw.decode("ascii")
    assert len(raw) < 1_000_000
    fields = CONTRACT["field_contract"]
    named = set()
    for scenario in SCENARIOS.values():
        payload = scenario["payload"]
        upgrade, policy = payload["upgrade"], payload["policy"]
        for key in upgrade or {}:
            named.add(f"upgrade.{key}")
        for kind in ("install", "excluded"):
            for row in (upgrade or {}).get(kind) or []:
                named.update(f"upgrade.{kind}[].{key}" for key in row)
        for key in policy or {}:
            named.add(f"policy.{key}")
        for row in (policy or {}).get("rows", []):
            named.update(f"policy.rows[].{key}" for key in row)
    # Each key is described under its own name or in its parent's text.
    for key in sorted(named):
        parent, _dot, leaf = key.rpartition(".")
        # An excluded row is an install row plus withheld_by.
        parent = parent.replace("upgrade.excluded[]", "upgrade.install").replace(
            "upgrade.install[]", "upgrade.install"
        )
        parent = parent.replace("policy.rows[]", "policy")
        assert key in fields or leaf in fields.get(parent, ""), key
    assert "6,000,000" in CONTRACT["body_budget"]
    assert "dnf_pending" in CONTRACT["config_contract"]
    assert CONTRACT["agent_min_version"] == "1.24.10"


def test_the_derived_scenarios_hold_only_what_differs():
    """A derived scenario reads its base's files: nothing is copied."""
    for name in DERIVED:
        directory = os.path.join(FIXTURE_DIR, name)
        assert os.listdir(directory) == ["inputs.json"]
        with open(os.path.join(directory, "inputs.json")) as f:
            raw = json.load(f)
        assert raw["base"] == "rocky9_step2_clean"
        assert set(raw) <= {"about", "base", "budget", "commands"}


def _moving(*values):
    """A _snapshot answering values in turn; every call takes the version
    lock's files (p2 outside-voice#3)."""
    answers = list(values)

    def snapshot(*_paths, locks=False):
        assert locks is True
        return answers.pop(0)

    return snapshot, answers


def _read_with(tmp_path, snapshot, seen=None):
    with replayed("rocky9_step2_clean", tmp_path, seen) as inputs, mock.patch.object(
        dnf_state, "_snapshot", snapshot
    ):
        return dnf_state.collect(
            dnf_state.RepositoryChecks(),
            inputs["version"],
            run_checks=inputs["checks_enabled"],
            pending=True,
        )


def test_a_move_during_step_2_reads_again(tmp_path):
    snapshot, left = _moving("a", "a", "b", "b", "b", "b")
    seen = []
    payload = _read_with(tmp_path, snapshot, seen)
    assert left == []
    assert payload == expected("rocky9_step2_clean")
    # Step 1 and step 2 each read twice; the boot time and the timer, read
    # before the consistent read, once.
    counts = Counter(seen)
    assert {k for k, n in counts.items() if n == 1} == {
        k for k in counts if k.startswith("systemctl ")
    }
    assert {n for k, n in counts.items() if not k.startswith("systemctl ")} == {2}


def test_a_second_move_during_step_2_sends_step_1_alone(tmp_path):
    snapshot, left = _moving("a", "a", "b", "b", "b", "c")
    payload = _read_with(tmp_path, snapshot)
    assert left == []
    assert payload["upgrade"] is None and payload["policy"] is None
    full = expected("rocky9_step2_clean")
    for key in full:
        if key not in ("hash", "upgrade", "policy"):
            assert payload[key] == full[key], key


def test_a_step_1_move_on_the_retry_keeps_the_first_step_1(tmp_path):
    snapshot, left = _moving("a", "a", "b", "b", "c")
    payload = _read_with(tmp_path, snapshot)
    assert left == []
    assert payload["upgrade"] is None and payload["policy"] is None
    assert payload["repositories"] == expected("rocky9_step2_clean")["repositories"]


def test_a_failed_retry_keeps_the_first_step_1(tmp_path):
    snapshot, _left = _moving("a", "a", "b", "b")
    calls = []
    real = dnf_state._read_once

    def read_once(*args):
        calls.append(args)
        if len(calls) == 2:
            raise dnf_state.DnfStateError("dnf_failed")
        return real(*args)

    with mock.patch.object(dnf_state, "_read_once", read_once):
        payload = _read_with(tmp_path, snapshot)
    assert len(calls) == 2
    assert payload["status"] == "ok"
    assert payload["upgrade"] is None and payload["policy"] is None


def test_an_unavailable_dnf5_on_the_retry_keeps_the_first_step_1(tmp_path):
    """p2 outside-voice#7: the retry's main dump naming no absolute cache
    raises DnfUnavailable; the first attempt's step 1 still ships."""
    snapshot, left = _moving("a", "a", "b", "b")
    calls = []
    real = dnf_state._main_dnf5

    def main_dnf5(reader):
        calls.append(reader)
        if len(calls) == 2:
            raise dnf_state.DnfUnavailable()
        return real(reader)

    with replayed("fedora_step2_clean", tmp_path) as inputs, mock.patch.object(
        dnf_state, "_snapshot", snapshot
    ), mock.patch.object(dnf_state, "_main_dnf5", main_dnf5):
        payload = dnf_state.collect(
            dnf_state.RepositoryChecks(),
            inputs["version"],
            run_checks=inputs["checks_enabled"],
            pending=True,
        )
    assert left == [] and len(calls) == 2
    assert payload["status"] == "ok"
    assert payload["upgrade"] is None and payload["policy"] is None
    full = expected("fedora_step2_clean")
    assert payload["repositories"] == full["repositories"]


@pytest.mark.parametrize("name", ["rocky9", "fedora"])
def test_boot_and_timer_are_read_before_the_consistent_read(name, tmp_path):
    """Moved ahead of the consistent read (ruled): the systemctl reads come
    first, so a step 2 read spending the budget never costs step 1 a
    section. The command set and payload are unchanged (the rpm_state
    contract's replays)."""
    seen = []
    with replayed(name, tmp_path, seen) as inputs:
        dnf_state.collect(
            dnf_state.RepositoryChecks(),
            inputs["version"],
            run_checks=inputs["checks_enabled"],
        )
    systemctl = [i for i, k in enumerate(seen) if k.startswith("systemctl ")]
    # dnf5's JSON support is asked before the read starts.
    others = [
        i
        for i, k in enumerate(seen)
        if not k.startswith("systemctl ") and not k.endswith(" repo info --help")
    ]
    assert systemctl and others and max(systemctl) < min(others)


def test_a_stalled_step_2_command_never_costs_step_1(tmp_path, monkeypatch):
    """The plain check-update abandoned at its deadline: every later step 2
    command fails at once (one abandoned step 2 command at a time), its
    sections read null or cut, and step 1 is sent whole."""

    class Stuck:
        def is_alive(self):
            return True

    real = dnf_state.call_bounded
    stalled = []

    def bounded(fn, timeout, name=None):
        if not stalled:
            stalled.append(timeout)
            raise dnf_state.WorkerTimeout(Stuck(), timeout)
        return real(fn, timeout, name=name)

    original = dnf_state._Reader.run

    def run(self, argv, pending=False):
        if pending:
            monkeypatch.setattr(dnf_state, "call_bounded", bounded)
        return original(self, argv, pending)

    monkeypatch.setattr(dnf_state._Reader, "run", run)
    seen = []
    with replayed("rocky9_step2_clean", tmp_path, seen) as inputs:
        payload = dnf_state.collect(
            dnf_state.RepositoryChecks(),
            inputs["version"],
            run_checks=inputs["checks_enabled"],
            pending=True,
        )
    full = expected("rocky9_step2_clean")
    assert payload["upgrade"] is None
    assert payload["policy"]["complete"] is False
    assert all(r["candidate"] is None for r in payload["policy"]["rows"])
    assert all("no_repository" not in r for r in payload["policy"]["rows"])
    for key in full:
        if key not in ("hash", "upgrade", "policy"):
            assert payload[key] == full[key], key
    # The stall is the first step 2 command; none reached the host after it.
    assert len(stalled) == 1
    assert not any(is_step2(k) for k in seen)


@pytest.mark.parametrize(
    "name, lock",
    [
        ("rocky9_step2", "etc/dnf/plugins/versionlock.list"),
        ("fedora_step2", "etc/dnf/versionlock.toml"),
    ],
)
def test_a_lock_changed_after_the_read_moves_neither_section(name, lock, tmp_path):
    """p3 outside-voice#1: the version lock is read once, inside the
    consistent read. A lock emptied afterwards (during the repository
    checks) changes neither step 1's `excluded` nor step 2's `withheld_by`,
    so the two never disagree."""
    real = dnf_state._repo_errors

    def repo_errors(*args):
        (tmp_path / lock).write_text("")
        return real(*args)

    with mock.patch.object(dnf_state, "_repo_errors", repo_errors):
        payload = collect(name, tmp_path)
    assert (tmp_path / lock).read_text() == ""
    assert payload == expected(name)
    locked = {r["pattern"] for r in payload["excluded"] if r["kind"] == "versionlock"}
    assert "fivenines-probe-locked" in locked
    withheld = {r["name"]: r["withheld_by"] for r in payload["upgrade"]["excluded"]}
    assert withheld["fivenines-probe-locked"] == "versionlock"


def test_an_exception_out_of_step_2_sends_step_1_alone(tmp_path, monkeypatch):
    """p3 outside-voice#4: read_pending is a boundary. A step 2 command
    worker that cannot start raises RuntimeError past the reader's own
    handlers: both pending sections read null, step 1 is sent as read, and
    the failure is logged at error once, then at debug."""
    real = dnf_state.call_bounded
    original = dnf_state._Reader.run
    logged = []

    def bounded(fn, timeout, name=None):
        raise RuntimeError("can't start new thread")

    def run(self, argv, pending=False):
        if pending:
            monkeypatch.setattr(dnf_state, "call_bounded", bounded)
        try:
            return original(self, argv, pending)
        finally:
            monkeypatch.setattr(dnf_state, "call_bounded", real)

    monkeypatch.setattr(dnf_state._Reader, "run", run)
    monkeypatch.setattr(dnf_state, "log", lambda m, level: logged.append((level, m)))
    dnf_state._pending_failures.clear()
    full = expected("rocky9_step2_clean")
    for level in ("error", "debug"):
        payload = collect_pending("rocky9_step2_clean", tmp_path / level)
        assert payload["upgrade"] is None and payload["policy"] is None
        for key in full:
            if key not in ("hash", "upgrade", "policy"):
                assert payload[key] == full[key], key
        assert logged[-1] == (
            level,
            "dnf_state: pending sections not read: RuntimeError:"
            " can't start new thread",
        )
    monkeypatch.setattr(dnf_state._Reader, "run", original)
    assert collect_pending("rocky9_step2_clean", tmp_path / "again") == full
    assert dnf_state.PENDING_BOUNDARY not in dnf_state._pending_failures


def collect_pending(name, root):
    with replayed(name, root) as inputs:
        return dnf_state.collect(
            dnf_state.RepositoryChecks(),
            inputs["version"],
            run_checks=inputs["checks_enabled"],
            pending=True,
        )
