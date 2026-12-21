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
ELF_MAGIC = b"\x7fELF"

posix_sh = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="POSIX sh")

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
    probe = subprocess.run(
        ["readelf", "-V", "-W", sys.executable],
        capture_output=True,
        text=True,
        env=dict(os.environ, LC_ALL="C"),
        timeout=60,
    )
    assert probe.returncode == 0 and not probe.stderr, probe.stderr
    if not re.search(r"Name: GLIBC_[0-9]", probe.stdout):
        pytest.skip("this interpreter needs no versioned glibc symbol (musl?)")
    passed = _run(tree, "999.0")
    assert passed.returncode == 0, passed.stderr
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
    # Value: protects=versions compare as numbers (2.100 is above 2.35);
    # fails_when=a plain sort or string compare replaces sort -V; why_new=every
    # other floor here also orders right as text; seam=none; no_claim=none
    # beyond protects
    wide = _run(tree, f"{major}.1{'0' * len(minor)}")
    assert wide.returncode == 0, wide.stderr


@needs_readelf
def test_the_default_floor_is_centos_7(tmp_path):
    tree, highest = _glibc_elf(tmp_path)
    result = _run(tree)
    expected = 1 if [int(p) for p in highest.split(".")] > [2, 17] else 0
    assert result.returncode == expected
    assert "2.17" in (result.stderr if expected else result.stdout)


def _loaded(pattern):
    """The path of a shared object this process loaded whose file name
    matches pattern (glibc's libc.so.6 and its loader), else None."""
    try:
        maps = Path("/proc/self/maps").read_text(encoding="utf-8")
    except OSError:
        return None
    for line in maps.splitlines():
        fields = line.split()
        if len(fields) >= 6 and re.search(pattern, os.path.basename(fields[5])):
            return fields[5]
    return None


# Value: protects=only the numeric GLIBC_ versions a file NEEDS count: not the
# ones it defines, not GLIBC_PRIVATE, and an ELF that needs none passes;
# fails_when=the awk window or the sed's digit match is dropped; why_new=the
# interpreter copy defines no version and needs no GLIBC_PRIVATE; seam=none;
# no_claim=the real build tree (this host's libc and loader stand in for it)
@needs_readelf
def test_only_the_numeric_versions_a_file_needs_count(tmp_path):
    libc = _loaded(r"^libc\.so\.6$")
    loader = _loaded(r"^ld-linux.*\.so")
    if libc is None or loader is None:
        pytest.skip("this process loaded no glibc libc.so.6 and loader")
    # The loader defines GLIBC_2.x versions and needs none.
    alone = tmp_path / "loader"
    alone.mkdir()
    shutil.copy(loader, alone / "ld.so")
    result = _run(alone, "2.0")
    assert result.returncode == 0, result.stderr
    assert "1 ELF files" in result.stdout
    assert "(highest: GLIBC_none)" in result.stdout
    # libc.so.6 needs GLIBC_PRIVATE from the loader beside numeric versions.
    tree = tmp_path / "tree"
    tree.mkdir()
    shutil.copy(libc, tree / "libc.so.6")
    shutil.copy(loader, tree / "ld.so")
    passed = _run(tree, "999.0")
    assert passed.returncode == 0, passed.stderr
    assert "2 ELF files" in passed.stdout
    assert re.search(r"highest: GLIBC_[0-9.]+, \S*libc\.so\.6\)", passed.stdout)
    failed = _run(tree, "2.0")
    assert failed.returncode == 1
    assert "libc.so.6 needs GLIBC_" in failed.stderr
    assert "ld.so needs" not in failed.stderr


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


@posix_sh
def test_without_readelf_the_check_fails_rather_than_passes(tmp_path):
    tools = tmp_path / "bin"
    tools.mkdir()
    for tool in (
        "sh",
        "find",
        "mktemp",
        "rm",
        "sed",
        "awk",
        "sort",
        "tail",
        "cat",
        "dd",
        "od",
        "tr",
        "grep",
    ):
        found = shutil.which(tool)
        if found:
            os.symlink(found, tools / tool)
    shutil.copy(sys.executable, tmp_path / "python")
    result = _run(tmp_path, env={"PATH": str(tools)})
    assert result.returncode == 2
    assert "readelf not found" in result.stderr


# Value: protects=the gate reads readelf in the C locale whatever the caller's;
# fails_when=the LC_ALL/LANGUAGE pin is dropped and a translated readelf makes
# every file read as needing nothing (exit 0); why_new=no host here has a
# binutils catalog, so the real readelf cannot show it; seam=none (a stub on
# PATH); no_claim=the stub stands in for a translated binutils
@posix_sh
def test_a_translated_readelf_cannot_pass_the_gate(tmp_path):
    tools = tmp_path / "bin"
    tools.mkdir()
    stub = tools / "readelf"
    stub.write_text(
        "#!/bin/sh\n"
        'if [ "${LC_ALL:-}" = C ] && [ -z "${LANGUAGE+set}" ]; then\n'
        "    echo \"Version needs section '.gnu.version_r' contains 1 entry:\"\n"
        "else\n"
        "    echo \"Abschnitt Versionsbedarf '.gnu.version_r' enthaelt 1 Eintrag:\"\n"
        "fi\n"
        'echo "  0x0010:   Name: GLIBC_2.34  Flags: none  Version: 2"\n'
    )
    stub.chmod(0o755)
    tree = tmp_path / "tree"
    tree.mkdir()
    (tree / "lib.so").write_bytes(ELF_MAGIC + b" stands for an ELF file\n")
    env = dict(
        os.environ,
        PATH=f"{tools}{os.pathsep}{os.environ['PATH']}",
        LC_ALL="de_DE.UTF-8",
        LANGUAGE="de",
    )
    result = _run(tree, "2.0", env=env)
    assert result.returncode == 1
    assert "lib.so needs GLIBC_2.34" in result.stderr


def _stub_tree(tmp_path, needs, status=0, error="", sections=True):
    """A tree holding one file with ELF magic and one data file, read by a
    readelf stub. `readelf -V` prints `needs` as the file's Version needs
    entries (none, and no section, when not `sections`: section headers
    stripped), `readelf -d` a dynamic section declaring them (DT_VERNEED);
    both exit with `status` after writing `error` on stderr. The stub fails
    loudly if asked about the data file."""
    tools = tmp_path / "bin"
    tools.mkdir()
    entries = "".join(
        f'    echo "  0x0010:   Name: {name}  Flags: none  Version: 2"\n'
        for name in needs
    )
    versions = (
        "    echo \"Version needs section '.gnu.version_r' contains 1 entry:\"\n"
        f"{entries}"
        "    echo \"Version symbols section '.gnu.version' contains 1 entry:\"\n"
        '    echo "  0x0020:   Name: GLIBC_99.0  Flags: none  Version: 3"\n'
        if sections
        else '    echo "No version information found in this file."\n'
    )
    stub = tools / "readelf"
    stub.write_text(
        "#!/bin/sh\n"
        'case "$3" in *data.bin) echo "readelf: asked about $3" >&2; exit 9 ;; esac\n'
        'if [ "$1" = -d ]; then\n'
        '    echo " 0x000000006ffffffe (VERNEED)            0x1718"\n'
        "else\n"
        f"{versions}"
        "fi\n" + (f'echo "{error}" >&2\n' if error else "") + f"exit {status}\n"
    )
    stub.chmod(0o755)
    tree = tmp_path / "tree"
    tree.mkdir()
    (tree / "lib.so").write_bytes(ELF_MAGIC + b"\x02\x01\x01")
    (tree / "data.bin").write_bytes(b"not an ELF file, readelf never reads it")
    env = dict(os.environ, PATH=f"{tools}{os.pathsep}{os.environ['PATH']}")
    return tree, env


# Value: protects=a file readelf fails on fails the gate (exit 2) instead of
# passing, and only files with ELF magic are read at all; fails_when=the gate
# goes back to `readelf -h || continue`, or a failed `readelf -V` reads as
# needing nothing; why_new=readelf crashes on data files of the real tree, and
# nothing else made it fail on an ELF file; seam=none (a stub on PATH);
# no_claim=the stub stands in for a readelf crash
@posix_sh
def test_an_elf_file_readelf_cannot_read_fails_the_gate(tmp_path):
    tree, env = _stub_tree(tmp_path, ["GLIBC_2.2.5"], status=1)
    result = _run(tree, env=env)
    assert result.returncode == 2
    assert "readelf -V cannot read" in result.stderr
    assert "lib.so" in result.stderr


# Value: protects=an error readelf writes while exiting 0 fails the gate;
# fails_when=only readelf's exit status is checked; why_new=binutils 2.40
# exits 0 on a section table past the end of the file (measured); seam=none (a
# stub on PATH); no_claim=the real truncated file (the CI step has one)
@posix_sh
def test_an_error_readelf_writes_fails_the_gate_whatever_its_status(tmp_path):
    tree, env = _stub_tree(
        tmp_path,
        ["GLIBC_2.2.5"],
        error="readelf: Error: Reading 1984 bytes extends past end of file",
    )
    result = _run(tree, "999.0", env=env)
    assert result.returncode == 2
    assert "extends past end of file" in result.stderr
    assert "readelf -V cannot read" in result.stderr


# Value: protects=a file whose dynamic section declares version needs that
# readelf -V cannot list (section headers stripped) fails the gate; fails_when=
# the DT_VERNEED cross-check goes and the file reads as needing nothing;
# why_new=every other test file has its section headers; seam=none (a stub on
# PATH); no_claim=a real stripped library (measured by hand on a copy of ls)
@posix_sh
def test_version_needs_readelf_cannot_list_fail_the_gate(tmp_path):
    tree, env = _stub_tree(tmp_path, ["GLIBC_2.34"], sections=False)
    result = _run(tree, "999.0", env=env)
    assert result.returncode == 2
    assert "declares version needs (DT_VERNEED)" in result.stderr


@posix_sh
@pytest.mark.skipif(
    hasattr(os, "geteuid") and os.geteuid() == 0, reason="root reads any file"
)
def test_a_file_the_gate_cannot_read_fails_it(tmp_path):
    tree, env = _stub_tree(tmp_path, ["GLIBC_2.2.5"])
    (tree / "data.bin").chmod(0)
    result = _run(tree, "999.0", env=env)
    assert result.returncode == 2
    assert "cannot read" in result.stderr


@posix_sh
def test_only_files_with_elf_magic_are_read(tmp_path):
    tree, env = _stub_tree(tmp_path, ["GLIBC_2.2.5", "GLIBC_2.17"])
    result = _run(tree, env=env)
    assert result.returncode == 0, result.stderr
    assert "1 ELF files" in result.stdout
    assert "highest: GLIBC_2.17" in result.stdout


# Value: protects=packed relocations (glibc 2.36) fail a 2.17 floor, any other
# GLIBC_ABI_ marker fails whatever the floor, GLIBC_PRIVATE is not compared;
# fails_when=only numeric versions are read again; why_new=no file this host
# has needs GLIBC_ABI_DT_RELR; seam=none (a stub on PATH); no_claim=a real
# DT_RELR library
@posix_sh
def test_glibc_abi_markers_count(tmp_path):
    tree, env = _stub_tree(
        tmp_path, ["GLIBC_2.2.5", "GLIBC_ABI_DT_RELR", "GLIBC_PRIVATE"]
    )
    failed = _run(tree, env=env)
    assert failed.returncode == 1
    assert "lib.so needs GLIBC_2.36" in failed.stderr
    passed = _run(tree, "2.36", env=env)
    assert passed.returncode == 0, passed.stderr
    assert "highest: GLIBC_2.36" in passed.stdout


@posix_sh
def test_an_undated_glibc_abi_marker_fails_the_gate(tmp_path):
    tree, env = _stub_tree(tmp_path, ["GLIBC_2.2.5", "GLIBC_ABI_GNU2_TLS"])
    result = _run(tree, "999.0", env=env)
    assert result.returncode == 1
    assert "lib.so needs GLIBC_ABI_GNU2_TLS, which this check cannot date" in (
        result.stderr
    )


# Value: protects=a floor that is not a dotted number stops the gate (exit 2);
# fails_when=the case check goes, and `v2.17` or `217` (sorted after every 2.x)
# passes a GLIBC_2.34 need, or an empty floor silently means the default; why_new=py2exe.sh passes a literal 2.17 only;
# seam=none; no_claim=none beyond protects
@posix_sh
@pytest.mark.parametrize(
    "floor", ["v2.17", "2,17", "abc", ".17", "2.", "2..17", "217", "3", ""]
)
def test_a_floor_that_is_not_a_version_stops_the_gate(tmp_path, floor):
    tree, env = _stub_tree(tmp_path, ["GLIBC_2.34"])
    result = _run(tree, floor, env=env)
    assert result.returncode == 2
    assert "the floor must be a version" in result.stderr


# Value: protects=a failed gate (exit 1 or 2) aborts the build before the tree
# ships; fails_when=the call is softened (`|| true`, a warning) or its branch
# loses the exit 1; why_new=the order check alone passed with the result
# ignored; seam=none; no_claim=that the build job runs it (static text check)
def test_py2exe_runs_the_gate_on_the_tree_before_it_ships():
    text = (REPO_ROOT / "py2exe.sh").read_text(encoding="utf-8")
    gate = text.index(
        'if ! sh ci/check-glibc-floor.sh "./build/$BINARY_NAME" 2.17; then\n'
    )
    assert text.index("--check-imports") < gate
    end = text.index("\nfi\n", gate)
    block = text[gate:end]
    assert "\n    exit 1" in block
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
    fallback = (REPO_ROOT / "py2exe.sh").read_text(encoding="utf-8")
    start = fallback.index(
        f'if [ "$BUILD_PY" != "{version}" ] || [ "$BUILD_PREFIX" != "$IMAGE_PREFIX" ]; then'
    )
    # Checked whether the library is pre-baked or not.
    assert start < fallback.index('if [ ! -f "$LIBPYTHON_PATH" ]; then')
    end = fallback.index("\nfi\n", start)
    assert "\n    exit 1" in fallback[start:end]
    assert version.startswith("3.11.")
    for name in ("Dockerfile", "Dockerfile.arm"):
        text = (REPO_ROOT / name).read_text(encoding="utf-8")
        start = text.index(f'if [ "$IMAGE_PY" != "{version}" ]; then')
        end = text.index("fi && \\", start)
        assert "exit 1;" in text[start:end], name
        # The image's own cp311 or nothing: no fallback to another interpreter.
        assert set(re.findall(r"/opt/python/(cp[0-9a-z-]+)", text)) == {
            "cp311-cp311"
        }, name
        guard = re.search(
            r'PYTHON_PATH="/opt/python/cp311-cp311" && \\\n'
            r'\s*if \[ ! -x "\$PYTHON_PATH/bin/python" \]; then \\\n'
            r"(?:.*\\\n){0,3}?\s*exit 1; \\\n\s*fi && \\\n",
            text,
        )
        assert guard, name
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
