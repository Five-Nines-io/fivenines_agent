"""Replays a recorded apt_state scenario (tests/fixtures/apt_state/<name>/)
through the real collector, with only its boundaries faked: the commands it
runs (by exact argv), the host files (under a temporary root), the clock, the
running kernel release, the check run id and the HTTP answers of the
repository checks."""

import json
import os
import subprocess
from contextlib import contextmanager
from email.utils import formatdate
from unittest import mock

from fivenines_agent import apt_state

FIXTURE_DIR = os.path.join(os.path.dirname(__file__), "fixtures", "apt_state")
CONTRACT_PATH = os.path.join(
    os.path.dirname(__file__), "fixtures", "apt_state_contract_payload.json"
)


def load_inputs(name):
    with open(os.path.join(FIXTURE_DIR, name, "inputs.json")) as f:
        return json.load(f)


def load_contract():
    with open(CONTRACT_PATH) as f:
        return json.load(f)


def _read(scenario_dir, relative):
    with open(os.path.join(scenario_dir, relative), "rb") as f:
        return f.read()


def materialize(root, scenario_dir, inputs):
    """The scenario's host files, directories and links under root."""
    for path in inputs.get("dirs", []):
        os.makedirs(os.path.join(root, path.lstrip("/")), exist_ok=True)
    for path, spec in inputs.get("files", {}).items():
        target = os.path.join(root, path.lstrip("/"))
        os.makedirs(os.path.dirname(target), exist_ok=True)
        if "from" in spec:
            data = _read(scenario_dir, spec["from"])
        else:
            data = spec["content"].encode("utf-8")
        with open(target, "wb") as f:
            f.write(data)
        os.utime(target, (spec["mtime"], spec["mtime"]))
    for path, link in inputs.get("symlinks", {}).items():
        target = os.path.join(root, path.lstrip("/"))
        os.makedirs(os.path.dirname(target), exist_ok=True)
        os.symlink(link, target)


def _spec(scenario_dir, commands, argv):
    """The recorded answer to argv: by its exact words, or, for a command
    whose arguments are a list (apt-cache policy of every installed
    package), by its first words plus the argument list in its args_file."""
    key = " ".join(argv)
    if key in commands:
        return commands[key]
    for prefix, spec in commands.items():
        if "args_file" in spec and key.startswith(prefix + " "):
            words = _read(scenario_dir, spec["args_file"]).decode().split()
            assert argv == prefix.split() + words, f"other arguments: {prefix!r}"
            return spec
    raise AssertionError(f"unexpected command: {key!r}")


def fake_run(scenario_dir, commands):
    def run(argv, **_kwargs):
        spec = _spec(scenario_dir, commands, argv)
        if "stdout_file" in spec:
            stdout = _read(scenario_dir, spec["stdout_file"])
        else:
            stdout = spec["stdout"].encode("utf-8")
        return subprocess.CompletedProcess(
            argv, spec["rc"], stdout=stdout, stderr=spec["stderr"].encode("utf-8")
        )

    return run


def fake_fetch(scenario_dir, inputs):
    answers = inputs.get("http", {})
    files = inputs.get("files", {})

    def fetch(url, headers, proxy, _timeout, _verify):
        assert url in answers, f"unexpected check: {url}"
        spec = answers[url]
        if "proxy" in spec:
            assert proxy == spec["proxy"], (url, proxy)
        release = "/var/lib/apt/lists/" + url.split("://", 1)[1].replace("/", "_")
        assert headers["If-Modified-Since"] == formatdate(
            files[release]["mtime"], usegmt=True
        )
        if "error" in spec:
            raise apt_state.CheckFailure(spec["error"])
        body = _read(scenario_dir, spec["body_file"]) if "body_file" in spec else b""
        # A recorded body is whole: the fetch read it to its end.
        return spec["status"], dict(spec.get("headers", {})), body, True

    return fetch


@contextmanager
def replayed(name, root):
    """Patch the collector's boundaries for scenario name; yields its inputs."""
    scenario_dir = os.path.join(FIXTURE_DIR, name)
    inputs = load_inputs(name)
    materialize(root, scenario_dir, inputs)
    with mock.patch.object(apt_state, "_ROOT", str(root)), mock.patch.object(
        apt_state.subprocess, "run", fake_run(scenario_dir, inputs["commands"])
    ), mock.patch.object(
        apt_state, "_now", return_value=inputs["now"]
    ), mock.patch.object(
        apt_state, "_running_release", return_value=inputs["uname_release"]
    ), mock.patch.object(
        apt_state, "_new_run_id", return_value=inputs["run_id"]
    ), mock.patch.object(
        apt_state, "_fetch", fake_fetch(scenario_dir, inputs)
    ), mock.patch.object(
        apt_state.time, "monotonic", return_value=1000.0
    ):
        yield inputs


def collect(name, root):
    """The payload the collector builds for scenario name."""
    with replayed(name, root) as inputs:
        return apt_state.collect_apt_state(
            apt_state.RepositoryChecks(),
            inputs["journal_readable"],
            sleep=lambda _s: False,
            run_checks=inputs["checks_enabled"],
        )
