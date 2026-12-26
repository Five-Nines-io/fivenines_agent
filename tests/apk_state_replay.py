"""Replays a recorded apk_state scenario (tests/fixtures/apk_state/<name>/)
through the real reader, with only its boundaries faked: the commands (by
exact argv), the host files (under a temporary root, with their times), the
clock, the running kernel release, the check run id and the answers of the
repository checks.

The recordings come from Alpine's published root archives, each set up as
root, then read by this reader as an ordinary user with the real apk and the
real mirrors. An index is kept up to its first 8 KiB: the reader opens no
more than its head. The installed list lost its maintainers' names and the lines
of its files, which the reader does not read.

FAILURES are what apk or a mirror answers when something is wrong, each laid
over the recorded container of Alpine 3.25: the outputs are those measured on
real roots, cut to the line that matters."""

import json
import os
import subprocess
from contextlib import contextmanager
from unittest import mock

from fivenines_agent import apk_state, apt_state
from tests import dnf_state_replay

FIXTURE_DIR = os.path.join(os.path.dirname(__file__), "fixtures", "apk_state")
CONTRACT_PATH = os.path.join(
    os.path.dirname(__file__), "fixtures", "apk_state_contract_payload.json"
)
BASE = "apk3_container"
SIMULATE = "apk upgrade --simulate"
NEWER = "apk version -l <"
COMMUNITY = "/var/cache/apk/APKINDEX.6473a856.tar.gz"
MAIN_URL = "https://cdn.alpinelinux.org/v3.25/main/x86_64/APKINDEX.tar.gz"


def load_inputs(name):
    with open(os.path.join(FIXTURE_DIR, name, "inputs.json")) as f:
        return json.load(f)


def load_contract():
    with open(CONTRACT_PATH) as f:
        return json.load(f)


def answer(stdout="", rc=0, stderr=""):
    return {"rc": rc, "stdout": stdout, "stderr": stderr}


def _stdout(inputs, key):
    path = os.path.join(FIXTURE_DIR, BASE, inputs["commands"][key]["stdout_file"])
    with open(path, encoding="utf-8") as f:
        return f.read()


def _policy(inputs):
    return next(k for k in inputs["commands"] if k.startswith("apk policy "))


def _command(key, *args, **kwargs):
    def change(inputs):
        inputs["commands"][key] = answer(*args, **kwargs)

    return change


def _raises(key, error):
    def change(inputs):
        inputs["raises"] = {key: error}

    return change


def _without(path):
    return lambda inputs: inputs["files"].pop(path)


def _repositories(text):
    def change(inputs):
        spec = inputs["files"]["/etc/apk/repositories"]
        spec.pop("from")
        spec["content"] = text

    return change


def _no_repository(inputs):
    _repositories("# none\n")(inputs)
    key = _policy(inputs)
    kept = [li for li in _stdout(inputs, key).splitlines(True) if "https://" not in li]
    inputs["commands"][key] = answer("".join(kept))


def _odd_line(inputs):
    text = "NOTE: a line of a later apk\n" + _stdout(inputs, SIMULATE)
    inputs["commands"][SIMULATE] = answer(text)


def _policy_refused(inputs):
    inputs["commands"][_policy(inputs)] = answer(rc=1)


def _head(**spec):
    return lambda inputs: inputs["http"].update({MAIN_URL: spec})


def _moves(inputs):
    inputs["moves"] = True


# name: (what happened, how the recorded inputs differ)
FAILURES = {
    "other_generation": (
        "an apk that is neither 2.14 nor 3",
        _command("apk --version", "apk-tools 2.12.7, compiled for x86_64.\n"),
    ),
    "installed_unreadable": (
        "/lib/apk/db/installed is not there or cannot be read",
        _without("/lib/apk/db/installed"),
    ),
    "version_refused": (
        "`apk version` ends in another code than 0",
        _command(NEWER, rc=1),
    ),
    "busy": ("apk worked during the read, twice in a row", _moves),
    "timeout": (
        "a command outlived its 60 s",
        _raises(SIMULATE, subprocess.TimeoutExpired("apk", 60)),
    ),
    "command_failed": (
        "a command could not be started",
        _raises("apk --version", PermissionError(13, "Permission denied")),
    ),
    "parse_failed": (
        "the version line is not one the agent knows",
        _command("apk --version", "apk 4\n"),
    ),
    "index_missing": (
        "one repository of two has no index on the machine",
        _without(COMMUNITY),
    ),
    "no_repository": ("no repository is configured", _no_repository),
    "line_not_read": (
        "a line begins with a space: apk 3 reads neither it nor what follows",
        _repositories(
            "https://cdn.alpinelinux.org/v3.25/main\n"
            "  https://cdn.alpinelinux.org/v3.25/community\n"
        ),
    ),
    "simulation_refused": (
        "`apk upgrade --simulate` ends in another code than 0",
        _command(
            SIMULATE,
            rc=99,
            stderr="WARNING: The repository tag for world dependency 'zlib@edge'"
            " does not exist\nERROR: Not continuing with upgrade due to missing"
            " repository tags.\n",
        ),
    ),
    "simulation_unknown_line": (
        "`apk upgrade --simulate` prints a line the agent does not know",
        _odd_line,
    ),
    "policy_refused": ("`apk policy` fails", _policy_refused),
    "check_no_answer": ("a mirror refuses the connection", _head(error="connect")),
    "check_http_error": ("a mirror answers another code than 200", _head(status=404)),
    "check_no_date": ("a mirror gives no date", _head(status=200)),
    "check_future_date": (
        "a mirror's date is ahead of the clock",
        _head(status=200, headers={"last-modified": "Fri, 01 Jan 2100 00:00:00 GMT"}),
    ),
}


def _fake_run(scenario_dir, inputs, seen):
    replay = dnf_state_replay.fake_run(scenario_dir, inputs["commands"], seen)
    raises = inputs.get("raises", {})

    def run(argv, **kwargs):
        if " ".join(argv) in raises:
            raise raises[" ".join(argv)]
        return replay(argv, **kwargs)

    return run


def _fake_fetch(scenario_dir, inputs):
    replay = dnf_state_replay.fake_fetch(scenario_dir, inputs)

    def fetch(url, headers, proxy, timeout, verify, method="GET"):
        assert method == "HEAD"
        return replay(url, headers, proxy, timeout, verify)

    return fetch


@contextmanager
def replayed(name, root, seen=None, change=None):
    """Patch the reader's boundaries for scenario name; yields its inputs."""
    scenario_dir = os.path.join(FIXTURE_DIR, name)
    inputs = load_inputs(name)
    if change is not None:
        change(inputs)
    dnf_state_replay.materialize(str(root), scenario_dir, inputs)
    snapshot = apk_state._snapshot
    if inputs.get("moves"):
        moments = iter(range(100))
        snapshot = lambda paths: next(moments)  # noqa: E731
    with mock.patch.object(apt_state, "_ROOT", str(root)), mock.patch.object(
        apt_state.subprocess, "run", _fake_run(scenario_dir, inputs, seen)
    ), mock.patch.object(
        apt_state, "_now", return_value=inputs["now"]
    ), mock.patch.object(
        apt_state, "_running_release", return_value=inputs["uname_release"]
    ), mock.patch.object(
        apt_state, "_new_run_id", return_value=inputs["run_id"]
    ), mock.patch.object(
        apt_state, "_fetch", _fake_fetch(scenario_dir, inputs)
    ), mock.patch.object(
        apt_state.time, "monotonic", return_value=1000.0
    ), mock.patch.object(
        apk_state, "_snapshot", snapshot
    ):
        yield inputs


def collect(name, root, seen=None, change=None):
    with replayed(name, root, seen, change) as inputs:
        return apk_state.collect(
            apk_state.RepositoryChecks(), run_checks=inputs["checks_enabled"]
        )


def failed(name, root):
    """The message of a failure."""
    return collect(BASE, root, change=FAILURES[name][1])


def difference(message, base):
    """What a full payload says otherwise than the recorded one: its fields
    that differ, whole, its hash left out."""
    return {k: v for k, v in message.items() if k != "hash" and base[k] != v}
