"""The pending contract's scenarios (WIN.3): each one's snapshot, made by the
helper's own run over the searches recorded as SYSTEM, and the reader's
inputs it is read with.

A scenario's inputs file (fixtures/windows_update_pending/<name>.json) names
its `base` (a WIN.1 recording, the reader's answers as the agent's account),
and either the helper `runs` that wrote its snapshot (each over a recording
of fixtures/windows_update_helper/, dated `at_s` seconds from the base's
`now`) or, for a SYNTHETIC scenario, what was changed (`synthetic`). Its
`snapshot` is what the reader's backend serves. `build_snapshot` replays the
runs; the contract test checks the committed snapshot is what they write.

Regenerate with `python -m tests.windows_update_pending_build` (it rewrites
the scenarios' inputs and the contract's payloads; the test then requires
the files unchanged)."""

import copy
import json
import pathlib
import secrets
from unittest.mock import patch

from fivenines_agent import windows_update as wu
from fivenines_agent import windows_update_common as common
from fivenines_agent import windows_update_files as files
from fivenines_agent import windows_update_helper as helper
from tests.windows_update_files_fake import FakeApi
from tests.windows_update_helper_replay import load, recorded_com
from tests.windows_update_replay import ReplayBackend

ROOT = pathlib.Path(__file__).parent.parent
FIXTURES = ROOT / "tests" / "fixtures"
INPUTS = FIXTURES / "windows_update_pending"
CONTRACT_PATH = FIXTURES / "windows_update_pending_contract_payload.json"
OFFSET = 43200  # the daily check's offset the runs draw: noon UTC


def canonical(value):
    return json.dumps(value, indent=2, ensure_ascii=True) + "\n"


def read_json(path):
    return json.loads(pathlib.Path(path).read_text(encoding="ascii"))


def base_inputs(spec):
    return read_json(ROOT / spec["base"])["inputs"]


def base_source(inputs):
    """The source key the helper reads from the same policies."""
    values = inputs["keys"].get(common.POLICY, {}).get("values", {})
    use = inputs["keys"].get(common.POLICY_AU, {}).get("values", {})
    return common.source_key(values.get("WUServer"), use.get("UseWUServer"))


class _Watchdog:
    def phase(self, name, budget, on_timeout=None):
        pass


class _Events:
    def __init__(self):
        self.lines = []

    def info(self, event_id, message):
        self.lines.append(message)

    warning = error = info


class _Clock:
    """monotonic(): a quarter second per reading."""

    def __init__(self):
        self.value = 0.0

    def __call__(self):
        self.value += 0.25
        return self.value


def build_snapshot(spec):
    """The bytes the scenario's helper runs leave in snapshot.json, with
    the run ids the spec names, in order."""
    inputs = base_inputs(spec)
    source = base_source(inputs)
    ids = iter(spec["run_ids"])
    api = FakeApi()
    with patch.object(secrets, "token_hex", lambda n: next(ids)), patch.object(
        secrets, "randbelow", lambda n: OFFSET
    ):
        for run in spec["runs"]:
            com = recorded_com(
                load(run["recording"]), run["pending"], run["hidden"], run["online"]
            )
            directory = files.HelperDirectory(api, write=True, sleep=lambda _: None)
            directory.open()
            at = inputs["now"] + run["at_s"]
            code = helper.run(
                com, directory, source, _Events(), _Watchdog(), lambda: at, _Clock()
            )
            directory.close()
            assert code == 0
    return api.file(common.SNAPSHOT_NAME)


def reader_inputs(spec):
    """The reader's inputs: the base's, with the snapshot served."""
    inputs = copy.deepcopy(base_inputs(spec))
    kind, value = spec["snapshot"]
    if kind == "data":
        value = json.dumps(value)
    inputs["snapshot"] = [kind, value]
    return inputs


def payload(spec, config):
    backend = ReplayBackend(reader_inputs(spec))
    return wu.collect(backend, wu.pending_requested(config)), backend


def pending_unchanged(contract):
    """server2025_pending's payload as the worker sends it once the server
    stores its pending section."""
    scenario = contract["scenarios"]["server2025_pending"]
    sent = copy.deepcopy(scenario["payload"])
    config = dict(scenario["config"], apt_upgrade_hash=sent["pending"]["hash"])
    return wu.unchanged_message(sent, config)


def scenario_specs():
    return {path.stem: read_json(path) for path in sorted(INPUTS.glob("*.json"))}


# --- Regeneration ------------------------------------------------------------------


def _regenerate():  # pragma: no cover - run by hand, its output is tested
    for path in sorted(INPUTS.glob("*.json")):
        spec = read_json(path)
        if spec.get("runs"):
            spec["snapshot"] = ["data", json.loads(build_snapshot(spec))]
        path.write_text(canonical(spec), encoding="ascii")
    contract = read_json(CONTRACT_PATH)
    for name, scenario in contract["scenarios"].items():
        spec = read_json(ROOT / scenario["inputs"])
        scenario["payload"] = payload(spec, scenario["config"])[0]
    contract["messages"]["pending_unchanged"]["example"] = pending_unchanged(contract)
    CONTRACT_PATH.write_text(canonical(contract), encoding="ascii")


if __name__ == "__main__":  # pragma: no cover
    _regenerate()
