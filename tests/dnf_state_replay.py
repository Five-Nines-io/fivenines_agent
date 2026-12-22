"""Replays a recorded dnf_state scenario (tests/fixtures/dnf_state/<name>/)
through the real reader, with only its boundaries faked: the commands it runs
(by exact argv, recorded as the unprivileged user under LC_ALL=C TZ=UTC), the
host files (under a temporary root), the clock, the running kernel release,
the machine, the check run id and the HTTP answers of the repository checks.

The recordings come from the probe branch probe/DNF.3-replay (deleted after
its output was committed): each image set up as root (a refresh, a repository
answering 404 and one whose host does not resolve, refreshed twice, one never
fetched, an id defined twice, an exclude), then every command of the read run
as user fivenines and every file it opens copied with its mtime.

A step 3 scenario (DNF.7, `events` true) reads the package events too, with
no cursor (the first read) unless it carries `events_cursor`, written to a
cursor file under the root; `events_max` lowers MAX_EVENTS for its read."""

import json
import os
import subprocess
from contextlib import contextmanager
from unittest import mock

from fivenines_agent import apt_state, dnf_events, dnf_state, package_state

FIXTURE_DIR = os.path.join(os.path.dirname(__file__), "fixtures", "dnf_state")
CONTRACT_PATH = os.path.join(
    os.path.dirname(__file__), "fixtures", "rpm_state_contract_payload.json"
)


def load_inputs(name):
    """A scenario's inputs. A derived scenario (DNF.5's synthetic edges)
    names its `base` scenario and holds only what differs: its commands
    replace or add to the base's, by exact argv; every other key replaces
    the base's. The base's files are read from the base's own directory."""
    with open(os.path.join(FIXTURE_DIR, name, "inputs.json")) as f:
        inputs = json.load(f)
    if "base" not in inputs:
        return inputs
    merged = load_inputs(inputs["base"])
    prefix = os.path.join("..", inputs["base"], "")
    specs = (
        list(merged["commands"].values())
        + list(merged["files"].values())
        + list(merged["http"].values())
    )
    for spec in specs:
        for field in ("stdout_file", "from", "body_file"):
            if field in spec:
                spec[field] = prefix + spec[field]
    for key, value in inputs.items():
        if key == "commands":
            merged["commands"].update(value)
        elif key != "base":
            merged[key] = value
    return merged


def load_contract():
    with open(CONTRACT_PATH) as f:
        return json.load(f)


def _read(scenario_dir, relative):
    with open(os.path.join(scenario_dir, relative), "rb") as f:
        return f.read()


def _target(root, path):
    target = os.path.join(root, path.lstrip("/"))
    os.makedirs(os.path.dirname(target), exist_ok=True)
    return target


def materialize(root, scenario_dir, inputs):
    """The scenario's host files (with their mtimes), the files whose content
    the read never opens (empty, mtime only), directories and links."""
    for path, spec in inputs["files"].items():
        target = _target(root, path)
        if "from" in spec:
            data = _read(scenario_dir, spec["from"])
        else:
            data = spec["content"].encode("utf-8")
        with open(target, "wb") as f:
            f.write(data)
        os.utime(target, ns=(spec["mtime_ns"], spec["mtime_ns"]))
    for path, mtime_ns in inputs["empty"].items():
        target = _target(root, path)
        open(target, "wb").close()
        os.utime(target, ns=(mtime_ns, mtime_ns))
    for path, mtime_ns in inputs["dirs"].items():
        target = _target(root, path)
        os.makedirs(target, exist_ok=True)
        os.utime(target, ns=(mtime_ns, mtime_ns))
    for path, link in inputs["symlinks"].items():
        os.symlink(link, _target(root, path))


def fake_run(scenario_dir, commands, seen=None):
    # A program the recording shows missing (systemctl in a container) is
    # missing whatever its arguments.
    absent = {k.split(" ", 1)[0] for k, v in commands.items() if v.get("missing")}

    def run(argv, **_kwargs):
        key = " ".join(argv)
        if key not in commands and argv[0] in absent:
            raise FileNotFoundError(2, "No such file or directory", argv[0])
        assert key in commands, f"unexpected command: {key!r}"
        if seen is not None:
            seen.append(key)
        spec = commands[key]
        if spec.get("missing"):
            raise FileNotFoundError(2, "No such file or directory", argv[0])
        if "stdout_file" in spec:
            stdout = _read(scenario_dir, spec["stdout_file"])
        else:
            stdout = spec["stdout"].encode("utf-8")
        return subprocess.CompletedProcess(
            argv, spec["rc"], stdout=stdout, stderr=spec["stderr"].encode("utf-8")
        )

    return run


def fake_fetch(scenario_dir, inputs):
    answers = inputs["http"]

    def fetch(url, headers, proxy, _timeout, _verify):
        assert url in answers, f"unexpected check: {url}"
        spec = answers[url]
        assert proxy == spec.get("proxy"), (url, proxy)
        assert "If-Modified-Since" not in headers
        if "error" in spec:
            raise apt_state.CheckFailure(spec["error"])
        body = _read(scenario_dir, spec["body_file"]) if "body_file" in spec else b""
        # A recorded body is whole: the fetch read it to its end.
        return spec["status"], dict(spec.get("headers", {})), body, True

    return fetch


@contextmanager
def replayed(name, root, seen=None, opened=None):
    """Patch the reader's boundaries for scenario name; yields its inputs.
    opened: a list each host path the reader asks for is appended to."""
    scenario_dir = os.path.join(FIXTURE_DIR, name)
    inputs = load_inputs(name)
    materialize(root, scenario_dir, inputs)
    with mock.patch.object(apt_state, "_ROOT", str(root)), mock.patch.object(
        dnf_state.subprocess,
        "run",
        fake_run(scenario_dir, inputs["commands"], seen),
    ), mock.patch.object(
        dnf_state, "_now", return_value=inputs["now"]
    ), mock.patch.object(
        apt_state, "_running_release", return_value=inputs["uname_release"]
    ), mock.patch.object(
        dnf_state, "_machine", return_value=inputs["machine"]
    ), mock.patch.object(
        apt_state, "_new_run_id", return_value=inputs["run_id"]
    ), mock.patch.object(
        apt_state, "_fetch", fake_fetch(scenario_dir, inputs)
    ), mock.patch.object(
        dnf_state.time, "monotonic", return_value=1000.0
    ), mock.patch.object(
        dnf_state, "_json_support", None
    ), mock.patch.object(
        dnf_state,
        "BODY_BUDGET_BYTES",
        inputs.get("budget", dnf_state.BODY_BUDGET_BYTES),
    ), mock.patch.object(
        dnf_events, "MAX_EVENTS", inputs.get("events_max", dnf_events.MAX_EVENTS)
    ), mock.patch.object(
        apt_state, "_path", _recording(apt_state._path, opened)
    ):
        yield inputs


def _recording(path, opened):
    if opened is None:
        return path

    def recorded(host_path):
        opened.append(host_path)
        return path(host_path)

    return recorded


def events_reader(inputs, root):
    """The step 3 reader of a scenario (None without `events`)."""
    if not inputs.get("events"):
        return None
    cursor_path = None
    if "events_cursor" in inputs:
        cursor_path = os.path.join(str(root), "cfg", dnf_events.CURSOR_FILE)
        os.makedirs(os.path.dirname(cursor_path), exist_ok=True)
        dnf_events.save_cursor(cursor_path, inputs["events_cursor"])
    return package_state.events_log(inputs["version"], cursor_path)


def collect(name, root, seen=None, opened=None, **override):
    """The payload the reader builds for scenario name. override: `pending`
    or `events` (a bool) in place of the scenario's own."""
    with replayed(name, root, seen, opened) as inputs:
        inputs = dict(inputs, **override)
        return dnf_state.collect(
            dnf_state.RepositoryChecks(),
            inputs["version"],
            run_checks=inputs["checks_enabled"],
            pending=inputs.get("pending", False),
            events=events_reader(inputs, root),
        )
