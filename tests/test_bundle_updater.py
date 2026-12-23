"""ci/bundle-updater.sh: what a release carries beside its binary."""

import pathlib
import subprocess
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent
BIN = "fivenines-agent-linux-amd64"
UPDATER = {
    "fivenines_updater.sh": 0o755,
    "fivenines-agent.service": 0o644,
    "fivenines-agent.openrc": 0o755,
    "fivenines-agent-updater.service": 0o644,
    "fivenines-agent-updater.path": 0o644,
    "fivenines-agent-updater.timer": 0o644,
    "fivenines-agent-updater.openrc": 0o755,
}
SHELL = {"fivenines-shell.socket": 0o644, "fivenines-shell@.service": 0o644}

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="a POSIX sh script")


def bundle(tree):
    script = str(ROOT / "ci/bundle-updater.sh")
    return subprocess.run(["sh", script, str(tree)], capture_output=True, text=True)


@pytest.fixture
def tree(tmp_path):
    made = tmp_path / BIN
    made.mkdir()
    (made / BIN).write_text("binary")
    (made / "CHECK_IMPORTS").write_text("pymongo")
    return made


def test_the_updater_finds_what_it_installs_and_the_shell_is_apart(tree):
    done = bundle(tree)
    assert done.returncode == 0, done.stderr
    for name, source, files in (
        ("updater", ROOT, UPDATER),
        ("shell", ROOT / "systemd", SHELL),
    ):
        # Whatever is in updater/, an installed updater may put on a machine.
        there = {path.name: path for path in (tree / name).iterdir()}
        assert set(there) == set(files)
        for file, mode in files.items():
            assert there[file].read_bytes() == (source / file).read_bytes()
            assert there[file].stat().st_mode & 0o777 == mode


@pytest.mark.parametrize("missing", [BIN, "CHECK_IMPORTS"])
def test_it_refuses_a_tree_that_is_not_a_release(tree, missing):
    (tree / missing).unlink()
    done = bundle(tree)
    assert done.returncode == 1
    assert missing in done.stderr
    assert not (tree / "shell").exists()
