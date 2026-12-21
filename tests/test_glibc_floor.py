"""ci/check-glibc-floor.sh, the gate py2exe.sh runs on every manylinux build so
that a library needing a glibc newer than CentOS 7's 2.17 fails the build, and
the pins that tie the manylinux builds to one CPython 3.11."""

import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT = REPO_ROOT / "ci" / "check-glibc-floor.sh"

needs_readelf = pytest.mark.skipif(
    not sys.platform.startswith("linux") or shutil.which("readelf") is None,
    reason="the gate runs readelf on Linux",
)


def _run(directory, *args, env=None):
    return subprocess.run(
        ["sh", str(SCRIPT), str(directory), *args],
        capture_output=True,
        text=True,
        env=env,
        timeout=60,
    )


def _glibc_elf(tmp_path):
    """A copy of this interpreter's executable: an ELF file that needs glibc
    symbol versions, read through the same 'Version needs' section."""
    tree = tmp_path / "tree"
    (tree / "_internal").mkdir(parents=True)
    shutil.copy(sys.executable, tree / "_internal" / "python")
    (tree / "CHECK_IMPORTS").write_text("pymongo\n")
    passed = _run(tree, "999.0")
    if passed.returncode != 0 or "GLIBC_none" in passed.stdout:
        pytest.skip("this interpreter needs no versioned glibc symbol (musl?)")
    highest = re.search(r"highest: GLIBC_([0-9.]+)", passed.stdout).group(1)
    return tree, highest


@needs_readelf
def test_a_file_needing_a_newer_glibc_fails_the_build(tmp_path):
    tree, highest = _glibc_elf(tmp_path)
    result = _run(tree, "2.0")
    assert result.returncode == 1
    assert "would not load on CentOS 7" in result.stderr
    assert f"_internal/python needs GLIBC_{highest}" in result.stderr


@needs_readelf
def test_the_floor_itself_passes_and_one_below_fails(tmp_path):
    tree, highest = _glibc_elf(tmp_path)
    at_floor = _run(tree, highest)
    assert at_floor.returncode == 0, at_floor.stderr
    assert "1 ELF files, none needs a glibc above" in at_floor.stdout
    major, minor = highest.split(".")[:2]
    if minor == "0":
        pytest.skip("no glibc version just below " + highest)
    below = _run(tree, f"{major}.{int(minor) - 1}")
    assert below.returncode == 1


@needs_readelf
def test_the_default_floor_is_centos_7(tmp_path):
    tree, highest = _glibc_elf(tmp_path)
    result = _run(tree)
    expected = 1 if [int(p) for p in highest.split(".")] > [2, 17] else 0
    assert result.returncode == expected
    assert "2.17" in (result.stderr if expected else result.stdout)


@needs_readelf
def test_no_elf_file_is_not_a_pass(tmp_path):
    (tmp_path / "README").write_text("not an ELF file\n")
    result = _run(tmp_path)
    assert result.returncode == 2
    assert "nothing was checked" in result.stderr


@needs_readelf
def test_a_missing_directory_is_not_a_pass(tmp_path):
    result = _run(tmp_path / "absent")
    assert result.returncode == 2


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="POSIX sh")
def test_without_readelf_the_check_fails_rather_than_passes(tmp_path):
    tools = tmp_path / "bin"
    tools.mkdir()
    for tool in ("sh", "find", "mktemp", "rm", "sed", "awk", "sort", "tail", "cat"):
        found = shutil.which(tool)
        if found:
            os.symlink(found, tools / tool)
    shutil.copy(sys.executable, tmp_path / "python")
    result = _run(tmp_path, env={"PATH": str(tools)})
    assert result.returncode == 2
    assert "readelf not found" in result.stderr


def test_py2exe_runs_the_gate_on_the_tree_before_it_ships():
    text = (REPO_ROOT / "py2exe.sh").read_text(encoding="utf-8")
    gate = text.index('sh ci/check-glibc-floor.sh "./build/$BINARY_NAME" 2.17')
    assert text.index("--check-imports") < gate
    assert gate < text.index("mv ./build/$BINARY_NAME")


def test_every_manylinux_build_uses_the_same_cpython_311():
    """Dockerfile, Dockerfile.arm and py2exe.sh's fallback build the shared
    libpython from one pinned CPython 3.11 source for /opt/python/cp311-cp311,
    the interpreter whose standard library the binary bundles with it."""
    pins = set()
    for name in ("Dockerfile", "Dockerfile.arm", "py2exe.sh"):
        text = (REPO_ROOT / name).read_text(encoding="utf-8")
        found = set(
            re.findall(r'"([0-9a-f]{64})  Python-(3\.[0-9]+\.[0-9]+)\.tgz"', text)
        )
        assert len(found) == 1, name
        pins |= found
        assert "cp310" not in text and "python3.10" not in text, name
        assert "/opt/python/cp311-cp311" in text, name
        assert "libpython3.11.so" in text, name
    assert len(pins) == 1
    ((_, version),) = pins
    assert version.startswith("3.11.")
    for name in ("Dockerfile", "Dockerfile.arm"):
        text = (REPO_ROOT / name).read_text(encoding="utf-8")
        assert f'"$IMAGE_PY" != "{version}"' in text, name
    pyproject = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert 'python = ">=3.11,<3.14"' in pyproject


def test_rapidfuzz_stays_held_for_the_manylinux2014_builders():
    """rapidfuzz 3.14+ publishes manylinux_2_28 Linux wheels only, which the
    glibc 2.17 builders cannot install with --only-binary."""
    build_tools = (REPO_ROOT / "ci" / "requirements" / "build-tools.in").read_text(
        encoding="utf-8"
    )
    assert "rapidfuzz<3.14" in [line.strip() for line in build_tools.splitlines()]
    pyproject = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert 'rapidfuzz = "<3.14"' in pyproject
