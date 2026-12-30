"""Tests for Synology SPK package structure validation."""

import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile

import pytest

# Synology SPK builder is a bash script that calls Linux-only tooling
# (tar, file, gzip in a Linux-shaped layout). Skip on Windows where
# `bash` either does not exist or invokes WSL with broken stdout/exit codes.
pytestmark = pytest.mark.skipif(
    sys.platform == "win32",
    reason="Synology SPK build script is Linux-only",
)


SYNOLOGY_DIR = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "synology"
)
BUILD_SPK = os.path.join(SYNOLOGY_DIR, "build_spk.sh")

REQUIRED_SPK_ENTRIES = [
    "INFO",
    "package.tgz",
    "scripts/start-stop-status",
    "scripts/preinst",
    "scripts/postinst",
    "conf/privilege",
    "WIZARD_UIFILES/install_uifile",
    "PACKAGE_ICON.PNG",
    "PACKAGE_ICON_256.PNG",
]


@pytest.fixture
def fake_binary(tmp_path):
    """Create fake binary directories mimicking py2exe.sh output for both arches."""
    for arch in ("amd64", "arm64"):
        binary_dir = tmp_path / "dist" / "linux" / f"fivenines-agent-synology-{arch}"
        binary_dir.mkdir(parents=True)
        binary = binary_dir / "fivenines-agent"
        binary.write_text("#!/bin/sh\necho fake-agent")
        binary.chmod(0o755)
        # Simulate a shared library alongside the binary.
        # Name is intentionally version-agnostic: the SPK test verifies that
        # any non-binary file in the dist dir gets packaged, not which Python
        # minor the real build bundles.
        (binary_dir / "libstub.so").write_text("fake-lib")
    return tmp_path


def test_build_spk_produces_valid_structure(fake_binary):
    """build_spk.sh produces an SPK with all required entries."""
    env = os.environ.copy()
    env["REPO_ROOT"] = str(fake_binary)
    result = subprocess.run(
        ["bash", BUILD_SPK, "1.0.0", "x86_64"],
        cwd=str(fake_binary),
        capture_output=True,
        text=True,
        env=env,
    )
    assert result.returncode == 0, f"build_spk.sh failed: {result.stderr}"

    spk_path = fake_binary / "dist" / "synology" / "fivenines-agent-1.0.0-x86_64.spk"
    assert spk_path.exists(), f"SPK not found at {spk_path}"

    with tarfile.open(str(spk_path), "r") as spk:
        members = [m.name for m in spk.getmembers()]

    for entry in REQUIRED_SPK_ENTRIES:
        assert entry in members, f"Missing required SPK entry: {entry}"


def test_build_spk_info_has_correct_metadata(fake_binary):
    """INFO file contains correct version and architecture."""
    env = os.environ.copy()
    env["REPO_ROOT"] = str(fake_binary)
    subprocess.run(
        ["bash", BUILD_SPK, "2.3.4", "aarch64"],
        cwd=str(fake_binary),
        capture_output=True,
        text=True,
        env=env,
    )

    spk_path = fake_binary / "dist" / "synology" / "fivenines-agent-2.3.4-aarch64.spk"
    with tarfile.open(str(spk_path), "r") as spk:
        info = spk.extractfile("INFO")
        assert info is not None
        content = info.read().decode("utf-8")

    assert 'version="2.3.4-0001"' in content
    assert 'arch="aarch64"' in content
    assert 'package="fivenines-agent"' in content


def test_build_spk_package_tgz_contains_binary(fake_binary):
    """package.tgz inside the SPK contains the agent binary."""
    env = os.environ.copy()
    env["REPO_ROOT"] = str(fake_binary)
    subprocess.run(
        ["bash", BUILD_SPK, "1.0.0", "x86_64"],
        cwd=str(fake_binary),
        capture_output=True,
        text=True,
        env=env,
    )

    spk_path = fake_binary / "dist" / "synology" / "fivenines-agent-1.0.0-x86_64.spk"
    with tarfile.open(str(spk_path), "r") as spk:
        pkg_tgz = spk.extractfile("package.tgz")
        assert pkg_tgz is not None
        # Write to a temp file so tarfile can read it
        with tempfile.NamedTemporaryFile(suffix=".tgz", delete=False) as tmp:
            tmp.write(pkg_tgz.read())
            tmp_path = tmp.name

    try:
        with tarfile.open(tmp_path, "r:gz") as pkg:
            members = [m.name for m in pkg.getmembers()]
        assert "./bin/fivenines-agent" in members
        # Shared libs should also be included
        assert "./bin/libstub.so" in members
        # Logrotate config must be inside package.tgz (target/conf/)
        assert "./conf/logrotate.conf" in members
    finally:
        os.unlink(tmp_path)


def test_build_spk_missing_binary(tmp_path):
    """build_spk.sh fails gracefully when binary is missing."""
    env = os.environ.copy()
    env["REPO_ROOT"] = str(tmp_path)
    result = subprocess.run(
        ["bash", BUILD_SPK, "1.0.0", "x86_64"],
        cwd=str(tmp_path),
        capture_output=True,
        text=True,
        env=env,
    )
    assert result.returncode != 0
    assert "Binary not found" in result.stderr or "Binary not found" in result.stdout


def test_build_spk_unsupported_arch(fake_binary):
    """build_spk.sh rejects unsupported architectures."""
    env = os.environ.copy()
    env["REPO_ROOT"] = str(fake_binary)
    result = subprocess.run(
        ["bash", BUILD_SPK, "1.0.0", "mips"],
        cwd=str(fake_binary),
        capture_output=True,
        text=True,
        env=env,
    )
    assert result.returncode != 0
    assert "Unsupported arch" in result.stderr or "Unsupported arch" in result.stdout


# --- The wizard's answers -----------------------------------------------------


@pytest.fixture
def package(fake_binary):
    """run(script, **answers): one script of a built package, with what the
    wizard sets in its environment, over the config directory run.etc."""
    env = {**os.environ, "REPO_ROOT": str(fake_binary)}
    subprocess.run(
        ["bash", BUILD_SPK, "1.0.0", "x86_64"], check=True, capture_output=True, env=env
    )
    spk = fake_binary / "dist" / "synology" / "fivenines-agent-1.0.0-x86_64.spk"
    with tarfile.open(spk, "r") as tar:
        tar.extractall(fake_binary / "spk", filter="data")
    etc = fake_binary / "etc"
    for name in ("preinst", "postinst"):
        script = fake_binary / "spk" / "scripts" / name
        text = script.read_text()
        assert "{{" not in text
        assert name == "preinst" or text.count("/var/packages/fivenines-agent/etc") == 1
        text = text.replace("/var/packages/fivenines-agent/etc", str(etc))
        script.write_text(text)

    def run(name, **answers):
        said = fake_binary / "said"
        said.unlink(missing_ok=True)
        result = subprocess.run(
            [fake_binary / "spk" / "scripts" / name],
            env={"PATH": os.environ["PATH"], "SYNOPKG_TEMP_LOGFILE": said, **answers},
            capture_output=True,
            text=True,
        )
        assert result.stderr == ""
        return result.returncode, said.read_text() if said.exists() else ""

    run.etc = etc
    return run


def _install(package, **answers):
    """What an installation does, in DSM's order."""
    assert package("preinst", **answers) == (0, "")
    assert package("postinst", **answers) == (0, "")


def _mode(path):
    return path.stat().st_mode & 0o777


def _wizard():
    with open(os.path.join(SYNOLOGY_DIR, "WIZARD_UIFILES", "install_uifile")) as f:
        return [
            (field["key"], field["validator"]["allowBlank"])
            for step in json.load(f)
            for item in step["items"]
            for field in item["subitems"]
        ]


def test_the_wizard_asks_for_the_token_and_may_be_given_an_address():
    assert _wizard() == [("wizard_token", False), ("wizard_server", True)]


@pytest.mark.parametrize("prefix", ["SYNOPKG_WZF_", ""])
def test_an_address_is_written_before_the_first_start(package, prefix):
    answers = {
        f"{prefix}wizard_token": "made-up",
        f"{prefix}wizard_server": " Monitoring.Example.internal:8443/ ",
    }
    _install(package, **answers)
    env = package.etc / ".env"
    assert env.read_text() == "API_URL=https://monitoring.example.internal:8443\n"
    assert (package.etc / "TOKEN").read_text() == "made-up\n"
    assert _mode(env) == _mode(package.etc / "TOKEN") == 0o600
    assert sorted(p.name for p in package.etc.iterdir()) == [".env", "TOKEN"]


@pytest.mark.parametrize("answer", [None, "", "  "])
def test_without_an_address_there_is_no_env(package, answer):
    answers = {} if answer is None else {"SYNOPKG_WZF_wizard_server": answer}
    _install(package, SYNOPKG_WZF_wizard_token="made-up", **answers)
    assert [p.name for p in package.etc.iterdir()] == ["TOKEN"]


@pytest.mark.parametrize(
    "address", ["http://mon.corp", "https://hunter2@mon.corp", "mon.corp/path", "a b"]
)
def test_an_address_the_agent_cannot_use_installs_nothing(package, address):
    code, said = package(
        "preinst", SYNOPKG_WZF_wizard_token="made-up", SYNOPKG_WZF_wizard_server=address
    )
    assert code == 1
    assert said.startswith("The address of the server cannot be used.")
    assert address not in said and "hunter2" not in said
    assert not package.etc.exists()


# What an earlier installation left: a mark of Windows, two addresses, the file
# of an authority and another setting.
OLD_ENV = (
    "\ufeffAPI_URL=old.example.internal\n"
    "API_CA_FILE='/var/packages/x/ca.pem'\n"
    ' export "API_URL" = other.example.internal\n'
    "LOG_LEVEL=debug"
)


def test_an_address_takes_the_place_of_the_one_there(package):
    package.etc.mkdir()
    env = package.etc / ".env"
    env.write_text(OLD_ENV, encoding="utf-8")
    env.chmod(0o644)
    _install(
        package,
        SYNOPKG_WZF_wizard_token="made-up",
        SYNOPKG_WZF_wizard_server="new.example.internal",
    )
    assert env.read_text() == (
        "API_URL=https://new.example.internal\n"
        "API_CA_FILE='/var/packages/x/ca.pem'\n"
        "LOG_LEVEL=debug\n"
    )
    assert _mode(env) == 0o600


def test_an_upgrade_changes_neither_file(package):
    package.etc.mkdir()
    (package.etc / ".env").write_text(OLD_ENV, encoding="utf-8")
    (package.etc / "TOKEN").write_text("the host's own\n")
    _install(package)
    assert (package.etc / ".env").read_text(encoding="utf-8") == OLD_ENV
    assert (package.etc / "TOKEN").read_text() == "the host's own\n"


@pytest.mark.parametrize("missing", ["mktemp", "awk", "mv"])
def test_no_token_without_the_address_it_goes_with(package, tmp_path, missing):
    """A write of the address that fails leaves no token, so no agent starts
    and sends it to another server."""
    package.etc.mkdir()
    (package.etc / ".env").write_text(OLD_ENV, encoding="utf-8")
    tools = tmp_path / "tools"
    tools.mkdir()
    for name in ("bash", "mkdir", "sed", "awk", "mktemp", "mv", "rm", "chmod", "chown"):
        (tools / name).symlink_to(shutil.which(name))
    (tools / missing).unlink()
    (tools / missing).write_text("#!/bin/bash\nexit 1\n")
    (tools / missing).chmod(0o755)
    code, said = package(
        "postinst",
        PATH=str(tools),
        SYNOPKG_WZF_wizard_token="made-up",
        SYNOPKG_WZF_wizard_server="new.example.internal",
    )
    assert code == 1
    assert said.startswith("The address of the server could not be written")
    assert [p.name for p in package.etc.iterdir()] == [".env"]
    assert (package.etc / ".env").read_text(encoding="utf-8") == OLD_ENV
