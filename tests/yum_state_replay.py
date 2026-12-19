"""Replays a recorded yum_state scenario (tests/fixtures/yum_state/<name>/)
through the real reader, with only its boundaries faked, as
dnf_state_replay does: the commands (by exact argv, recorded as the
unprivileged user under LC_ALL=C TZ=UTC), the host files (under a temporary
root, with their recorded mtimes), the ctimes the recording measured (a test
cannot set a ctime: the reader's one ctime read is patched), the clock, the
running kernel release, the machine, the check run id and the HTTP answers
of the repository checks.

The recordings come from the probe branch probe/yum1-record (deleted after
its output was committed): the official container images and the CentOS 7
cloud image under QEMU/KVM, each set up as root, then every command of the
read run as user fivenines and every file it reads copied with its mtime
and ctime."""

import json
import os
from contextlib import contextmanager
from unittest import mock

from fivenines_agent import apt_state, dnf_state, yum_state
from tests import dnf_state_replay

FIXTURE_DIR = os.path.join(os.path.dirname(__file__), "fixtures", "yum_state")
CONTRACT_PATH = os.path.join(
    os.path.dirname(__file__), "fixtures", "yum_state_contract_payload.json"
)


def load_inputs(name):
    with open(os.path.join(FIXTURE_DIR, name, "inputs.json")) as f:
        return json.load(f)


def load_contract():
    with open(CONTRACT_PATH) as f:
        return json.load(f)


def fake_ctime(root, ctimes):
    def ctime(path, st):
        host = "/" + os.path.relpath(path, root)
        if host in ctimes:
            return ctimes[host] / 1e9
        return st.st_mtime

    return ctime


@contextmanager
def replayed(name, root, seen=None):
    """Patch the reader's boundaries for scenario name; yields its inputs."""
    scenario_dir = os.path.join(FIXTURE_DIR, name)
    inputs = load_inputs(name)
    dnf_state_replay.materialize(root, scenario_dir, inputs)
    with mock.patch.object(apt_state, "_ROOT", str(root)), mock.patch.object(
        dnf_state.subprocess,
        "run",
        dnf_state_replay.fake_run(scenario_dir, inputs["commands"], seen),
    ), mock.patch.object(
        dnf_state, "_now", return_value=inputs["now"]
    ), mock.patch.object(
        apt_state, "_running_release", return_value=inputs["uname_release"]
    ), mock.patch.object(
        dnf_state, "_machine", return_value=inputs["machine"]
    ), mock.patch.object(
        apt_state, "_new_run_id", return_value=inputs["run_id"]
    ), mock.patch.object(
        apt_state, "_fetch", dnf_state_replay.fake_fetch(scenario_dir, inputs)
    ), mock.patch.object(
        dnf_state.time, "monotonic", return_value=1000.0
    ), mock.patch.object(
        yum_state, "_ctime", fake_ctime(str(root), inputs["ctimes"])
    ):
        yield inputs


def collect(name, root, seen=None):
    """The payload the reader builds for scenario name."""
    with replayed(name, root, seen) as inputs:
        return yum_state.collect(
            yum_state.RepositoryChecks(), run_checks=inputs["checks_enabled"]
        )
